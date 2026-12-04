//! Streaming encryption and decryption primitives (AES-256-GCM & XChaCha20-Poly1305)
//! and `.ffen` header format definitions.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{FfenError, Result};

pub(crate) struct CancellableReader<'a, R> {
    inner: R,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R> CancellableReader<'a, R> {
    pub(crate) fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
        Self { inner, cancel }
    }
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return Err(io::Error::other(crate::error::OperationCancelled));
        }
        self.inner.read(buffer)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_stream_with_cancel<R: Read, W: Write, F: FnMut(u64)>(
    reader: &mut R,
    writer: &mut W,
    key: &Key256,
    cipher: CipherSuite,
    layer: LayerKind,
    id: Uuid,
    chunk_size: u32,
    progress: F,
    cancel: Option<&AtomicBool>,
) -> Result<EncryptStats> {
    encrypt_stream(
        &mut CancellableReader::new(reader, cancel),
        writer,
        key,
        cipher,
        layer,
        id,
        chunk_size,
        progress,
    )
}

pub(crate) fn decrypt_stream_with_cancel<R: Read, W: Write, F: FnMut(u64)>(
    reader: &mut R,
    writer: &mut W,
    key: &Key256,
    progress: F,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptStats> {
    decrypt_stream(
        &mut CancellableReader::new(reader, cancel),
        writer,
        key,
        progress,
    )
}

pub(crate) fn verify_file_with_cancel(
    path: &Path,
    key: &Key256,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptStats> {
    verify_file_with_cancel_progress(path, key, cancel, |_| {})
}

pub(crate) fn verify_file_with_cancel_progress<F: FnMut(u64)>(
    path: &Path,
    key: &Key256,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<DecryptStats> {
    let src_file = File::open(path)?;
    let buf_cap = adaptive_io_buf_capacity(&src_file);
    let mut reader = CancellableReader::new(BufReader::with_capacity(buf_cap, src_file), cancel);
    let mut sink = io::sink();
    decrypt_stream(&mut reader, &mut sink, key, on_progress)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_file_with_cancel(
    src: &Path,
    dst: &Path,
    key: &Key256,
    cipher: CipherSuite,
    layer: LayerKind,
    id: Uuid,
    cancel: Option<&AtomicBool>,
) -> Result<EncryptStats> {
    encrypt_file_with_cancel_progress(src, dst, key, cipher, layer, id, cancel, |_| {})
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_file_with_cancel_progress<F: FnMut(u64)>(
    src: &Path,
    dst: &Path,
    key: &Key256,
    cipher: CipherSuite,
    layer: LayerKind,
    id: Uuid,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<EncryptStats> {
    let src_file = File::open(src)?;
    let buf_cap = adaptive_io_buf_capacity(&src_file);
    let mut reader = CancellableReader::new(BufReader::with_capacity(buf_cap, src_file), cancel);
    let mut writer = BufWriter::with_capacity(buf_cap, File::create(dst)?);
    let res = (|| -> Result<EncryptStats> {
        let stats = encrypt_stream(
            &mut reader,
            &mut writer,
            key,
            cipher,
            layer,
            id,
            DEFAULT_CHUNK_SIZE,
            on_progress,
        )?;
        writer.flush()?;
        Ok(stats)
    })();
    if res.is_err() {
        drop(writer);
        let _ = std::fs::remove_file(dst);
    }
    res
}

pub(crate) fn decrypt_file_with_cancel(
    src: &Path,
    dst: &Path,
    key: &Key256,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptStats> {
    decrypt_file_with_cancel_progress(src, dst, key, cancel, |_| {})
}

pub(crate) fn decrypt_file_with_cancel_progress<F: FnMut(u64)>(
    src: &Path,
    dst: &Path,
    key: &Key256,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<DecryptStats> {
    let src_file = File::open(src)?;
    let buf_cap = adaptive_io_buf_capacity(&src_file);
    let mut reader = CancellableReader::new(BufReader::with_capacity(buf_cap, src_file), cancel);
    let mut writer = BufWriter::with_capacity(
        buf_cap,
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)?,
    );
    let res = (|| -> Result<DecryptStats> {
        let stats = decrypt_stream(&mut reader, &mut writer, key, on_progress)?;
        writer.flush()?;
        Ok(stats)
    })();
    if res.is_err() {
        drop(writer);
        let _ = std::fs::remove_file(dst);
    }
    res
}

/// Magic header bytes identifying a `.ffen` binary stream.
pub const EVAULT_MAGIC: [u8; 4] = *b"FFEN";

/// Current `.ffen` binary format version.
pub const EVAULT_VERSION: u8 = 1;

/// Default streaming chunk size (256 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 256 * 1024;

/// Maximum permitted chunk size (64 MiB) to guard against malformed headers.
pub const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;

/// AEAD authentication tag length in bytes (16 bytes for both AES-256-GCM and XChaCha20-Poly1305).
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum chunk count permitted per AES-256-GCM stream to stay safely within NIST SP 800-38D limits.
pub const MAX_CHUNKS_AES_GCM: u64 = u32::MAX as u64;

/// Buffer capacity (1 MiB) used for buffered file I/O helpers.
const IO_BUF_CAPACITY: usize = 1024 * 1024;

/// Maximum serialized `.ffen` header size: 28-byte fixed prefix + up to 24-byte nonce.
const MAX_HEADER_LEN: usize = 28 + 24;

/// 256-bit symmetric key wrapper that automatically zeroizes memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key256([u8; 32]);

impl Key256 {
    /// Generates a cryptographically secure random 256-bit key using `OsRng`.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Constructs a `Key256` from raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the underlying 32-byte key array.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Key256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key256([REDACTED])")
    }
}

/// Supported AEAD cipher suites for `.ffen` streams.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherSuite {
    /// AES-256-GCM with a 12-byte (96-bit) base nonce.
    Aes256Gcm = 1,
    /// XChaCha20-Poly1305 with a 24-byte (192-bit) base nonce.
    XChaCha20Poly1305 = 2,
}

impl CipherSuite {
    /// Returns the human-readable algorithm name.
    pub fn as_str(&self) -> &'static str {
        match self {
            CipherSuite::Aes256Gcm => "AES-256-GCM",
            CipherSuite::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        }
    }

    /// Parses a `CipherSuite` from its wire byte representation.
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(CipherSuite::Aes256Gcm),
            2 => Ok(CipherSuite::XChaCha20Poly1305),
            other => Err(FfenError::InvalidFormat(format!(
                "unknown cipher suite id: {other}"
            ))),
        }
    }

    /// Returns the required base nonce length in bytes for this cipher suite.
    pub fn nonce_len(&self) -> usize {
        match self {
            CipherSuite::Aes256Gcm => 12,
            CipherSuite::XChaCha20Poly1305 => 24,
        }
    }
}

/// Logical encryption layer stored inside a `.ffen` stream.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayerKind {
    /// Individual encrypted file payload.
    File = 1,
    /// Encrypted folder container (tar archive + manifest).
    FolderContainer = 2,
    /// Outer wrapper layer encrypting a folder container with an independent cipher/key.
    OuterWrapper = 3,
}

impl LayerKind {
    /// Returns the human-readable layer name.
    pub fn as_str(&self) -> &'static str {
        match self {
            LayerKind::File => "File",
            LayerKind::FolderContainer => "FolderContainer",
            LayerKind::OuterWrapper => "OuterWrapper",
        }
    }

    /// Parses a `LayerKind` from its wire byte representation.
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(LayerKind::File),
            2 => Ok(LayerKind::FolderContainer),
            3 => Ok(LayerKind::OuterWrapper),
            other => Err(FfenError::InvalidFormat(format!(
                "unknown layer kind id: {other}"
            ))),
        }
    }
}

/// Binary header for `.ffen` encrypted streams.
///
/// Wire layout:
/// - `magic`: `[u8; 4]` (`b"FFEN"`)
/// - `version`: `u8` (`1`)
/// - `cipher`: `u8` (`CipherSuite`)
/// - `layer_kind`: `u8` (`LayerKind`)
/// - `chunk_size`: `u32` LE
/// - `entry_id`: `[u8; 16]` (UUID bytes)
/// - `nonce_len`: `u8` (12 or 24)
/// - `base_nonce`: `[u8; nonce_len]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaultHeader {
    pub version: u8,
    pub cipher: CipherSuite,
    pub layer_kind: LayerKind,
    pub chunk_size: u32,
    pub entry_id: Uuid,
    pub base_nonce: Vec<u8>,
}

impl EvaultHeader {
    /// Creates a new `EvaultHeader` with a fresh random `base_nonce`.
    pub fn new(
        cipher: CipherSuite,
        layer_kind: LayerKind,
        chunk_size: u32,
        entry_id: Uuid,
    ) -> Result<Self> {
        validate_chunk_size(chunk_size)?;
        let mut base_nonce = vec![0u8; cipher.nonce_len()];
        OsRng.fill_bytes(&mut base_nonce);
        Ok(Self {
            version: EVAULT_VERSION,
            cipher,
            layer_kind,
            chunk_size,
            entry_id,
            base_nonce,
        })
    }

    /// Serializes this header into a stack buffer, returning `(buffer, len)`.
    fn to_stack_bytes(&self) -> Result<([u8; MAX_HEADER_LEN], usize)> {
        if self.version != EVAULT_VERSION {
            return Err(FfenError::InvalidFormat(format!(
                "unsupported .ffen vault version: {}",
                self.version
            )));
        }
        validate_chunk_size(self.chunk_size)?;
        let expected_nonce_len = self.cipher.nonce_len();
        if self.base_nonce.len() != expected_nonce_len {
            return Err(FfenError::InvalidFormat(format!(
                "invalid nonce length {} for {} (expected {})",
                self.base_nonce.len(),
                self.cipher.as_str(),
                expected_nonce_len
            )));
        }

        let total_len = 28 + expected_nonce_len;
        let mut buf = [0u8; MAX_HEADER_LEN];
        buf[0..4].copy_from_slice(&EVAULT_MAGIC);
        buf[4] = self.version;
        buf[5] = self.cipher as u8;
        buf[6] = self.layer_kind as u8;
        buf[7..11].copy_from_slice(&self.chunk_size.to_le_bytes());
        buf[11..27].copy_from_slice(self.entry_id.as_bytes());
        buf[27] = expected_nonce_len as u8;
        buf[28..total_len].copy_from_slice(&self.base_nonce);
        Ok((buf, total_len))
    }

    /// Serializes this header into its canonical wire byte representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let (buf, len) = self.to_stack_bytes()?;
        Ok(buf[..len].to_vec())
    }

    /// Writes this header in binary format to `writer`.
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<()> {
        let (buf, len) = self.to_stack_bytes()?;
        writer.write_all(&buf[..len])?;
        Ok(())
    }

    /// Reads and validates an `EvaultHeader` from `reader`.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        let (header, _raw, _raw_len) = Self::read_from_with_bytes(reader)?;
        Ok(header)
    }

    /// Reads an `EvaultHeader` and returns the parsed header along with its exact wire bytes on the stack.
    fn read_from_with_bytes<R: Read>(
        reader: &mut R,
    ) -> Result<(Self, [u8; MAX_HEADER_LEN], usize)> {
        // Fixed prefix: 4 (magic) + 1 (ver) + 1 (cipher) + 1 (layer) + 4 (chunk) + 16 (uuid) + 1 (nonce_len) = 28 bytes
        let mut raw = [0u8; MAX_HEADER_LEN];
        read_exact_checked(reader, &mut raw[..28], ".ffen header")?;

        if raw[0..4] != EVAULT_MAGIC {
            return Err(FfenError::InvalidFormat(
                "invalid .ffen magic bytes".to_string(),
            ));
        }

        let version = raw[4];
        if version != EVAULT_VERSION {
            return Err(FfenError::InvalidFormat(format!(
                "unsupported .ffen vault version: {version}"
            )));
        }

        let cipher = CipherSuite::from_u8(raw[5])?;
        let layer_kind = LayerKind::from_u8(raw[6])?;

        let chunk_size = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        validate_chunk_size(chunk_size)?;

        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&raw[11..27]);
        let entry_id = Uuid::from_bytes(uuid_bytes);

        let nonce_len = raw[27] as usize;
        if nonce_len != cipher.nonce_len() {
            return Err(FfenError::InvalidFormat(format!(
                "nonce length mismatch: header has {nonce_len}, expected {} for {}",
                cipher.nonce_len(),
                cipher.as_str()
            )));
        }

        let total_len = 28 + nonce_len;
        read_exact_checked(reader, &mut raw[28..total_len], ".ffen base nonce")?;
        let base_nonce = raw[28..total_len].to_vec();

        let header = Self {
            version,
            cipher,
            layer_kind,
            chunk_size,
            entry_id,
            base_nonce,
        };
        Ok((header, raw, total_len))
    }
}

/// Reads and parses only the `EvaultHeader` from a file on disk.
pub fn read_evault_header(path: &Path) -> Result<EvaultHeader> {
    let mut reader = BufReader::with_capacity(64, File::open(path)?);
    EvaultHeader::read_from(&mut reader)
}

/// Statistics returned after encrypting a stream or file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptStats {
    pub header: EvaultHeader,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub plaintext_sha256: [u8; 32],
    pub ciphertext_sha256: [u8; 32],
}

/// Statistics returned after decrypting or verifying a stream or file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptStats {
    pub header: EvaultHeader,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: [u8; 32],
}

/// Encrypts a plaintext stream into `.ffen` chunked AEAD format.
///
/// `on_progress` is invoked after each chunk with the cumulative plaintext byte count processed.
///
/// # Security Invariant
/// Each call generates a fresh random base nonce and XORs the 64-bit chunk index into the last
/// 8 bytes. For `CipherSuite::Aes256Gcm` (96-bit nonce), callers **must** use a fresh random
/// `Key256` per stream rather than reusing a single key across many multi-chunk streams.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream<R: Read, W: Write, F: FnMut(u64)>(
    reader: &mut R,
    writer: &mut W,
    key: &Key256,
    cipher: CipherSuite,
    layer_kind: LayerKind,
    entry_id: Uuid,
    chunk_size: u32,
    mut on_progress: F,
) -> Result<EncryptStats> {
    let header = EvaultHeader::new(cipher, layer_kind, chunk_size, entry_id)?;
    let (header_raw, header_len) = header.to_stack_bytes()?;
    let header_bytes = &header_raw[..header_len];
    let aead = AeadCipher::new(cipher, key);

    let mut out = HashingWriter::new(writer);
    out.write_all(header_bytes)?;

    let mut plaintext_hasher = Sha256::new();
    let mut plaintext_bytes: u64 = 0;

    let nonce_len = header.base_nonce.len();
    let nonce_offset = nonce_len - 8;
    let mut nonce_buf = [0u8; 24];
    nonce_buf[..nonce_len].copy_from_slice(&header.base_nonce);

    let mut aad_buf = [0u8; 64];
    debug_assert!(header_len + 9 <= aad_buf.len());
    aad_buf[..header_len].copy_from_slice(header_bytes);

    let chunk_cap = chunk_size as usize;
    // Reusable frame buffer with 16-byte-aligned payload for SIMD/AES-NI/SHA-NI:
    // [12-byte pad][4-byte ct_len LE][chunk_cap plaintext/ciphertext][16-byte AEAD tag]
    const PAYLOAD_OFFSET: usize = 16;
    const LEN_OFFSET: usize = PAYLOAD_OFFSET - 4;
    let frame_cap = PAYLOAD_OFFSET + chunk_cap + AEAD_TAG_LEN;
    let mut cur_buf = Zeroizing::new(vec![0u8; frame_cap]);
    // Lazily allocated only if the stream spans multiple chunks.
    let mut next_buf = Zeroizing::new(Vec::new());

    let mut cur_len = read_chunk(
        reader,
        &mut cur_buf[PAYLOAD_OFFSET..PAYLOAD_OFFSET + chunk_cap],
    )?;
    let mut chunk_index: u64 = 0;

    loop {
        let (is_final, next_len) = if cur_len < chunk_cap {
            (true, 0)
        } else {
            if next_buf.is_empty() {
                next_buf.resize(frame_cap, 0);
            }
            let n = read_chunk(
                reader,
                &mut next_buf[PAYLOAD_OFFSET..PAYLOAD_OFFSET + chunk_cap],
            )?;
            (n == 0, n)
        };

        let pt_slice = &mut cur_buf[PAYLOAD_OFFSET..PAYLOAD_OFFSET + cur_len];
        plaintext_hasher.update(&*pt_slice);
        plaintext_bytes = plaintext_bytes
            .checked_add(cur_len as u64)
            .ok_or_else(|| FfenError::Crypto("plaintext length overflow".to_string()))?;

        derive_chunk_nonce_into(
            &header.base_nonce,
            nonce_offset,
            chunk_index,
            &mut nonce_buf[..nonce_len],
        );
        update_chunk_aad(&mut aad_buf, header_len, chunk_index, is_final);
        let aad = &aad_buf[..header_len + 9];

        let tag = aead.encrypt_in_place_detached(&nonce_buf[..nonce_len], aad, pt_slice)?;

        let ct_len_usize = cur_len + AEAD_TAG_LEN;
        let ct_len = u32::try_from(ct_len_usize).map_err(|_| {
            FfenError::Crypto("ciphertext chunk length exceeds u32::MAX".to_string())
        })?;
        cur_buf[LEN_OFFSET..PAYLOAD_OFFSET].copy_from_slice(&ct_len.to_le_bytes());
        cur_buf[PAYLOAD_OFFSET + cur_len..PAYLOAD_OFFSET + ct_len_usize].copy_from_slice(&tag);
        out.write_all(&cur_buf[LEN_OFFSET..PAYLOAD_OFFSET + ct_len_usize])?;

        on_progress(plaintext_bytes);

        if is_final {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| FfenError::Crypto("chunk index overflow".to_string()))?;
        if cipher == CipherSuite::Aes256Gcm && chunk_index >= MAX_CHUNKS_AES_GCM {
            return Err(FfenError::Crypto(
                "AES-256-GCM stream chunk limit exceeded".to_string(),
            ));
        }
        std::mem::swap(&mut cur_buf, &mut next_buf);
        cur_len = next_len;
    }

    let (ciphertext_bytes, ciphertext_sha256) = out.finish();
    let plaintext_sha256: [u8; 32] = plaintext_hasher.finalize().into();

    Ok(EncryptStats {
        header,
        plaintext_bytes,
        ciphertext_bytes,
        plaintext_sha256,
        ciphertext_sha256,
    })
}

/// Decrypts a `.ffen` chunked AEAD stream and verifies header, chunk order, and finality.
///
/// `on_progress` is invoked after each chunk with the cumulative plaintext byte count written.
pub fn decrypt_stream<R: Read, W: Write, F: FnMut(u64)>(
    reader: &mut R,
    writer: &mut W,
    key: &Key256,
    mut on_progress: F,
) -> Result<DecryptStats> {
    let (header, header_raw, header_len) = EvaultHeader::read_from_with_bytes(reader)?;
    let aead = AeadCipher::new(header.cipher, key);
    let max_ct_len = header.chunk_size as usize + AEAD_TAG_LEN;

    let mut plaintext_hasher = Sha256::new();
    let mut plaintext_bytes: u64 = 0;
    let mut chunk_index: u64 = 0;

    let mut next_len_bytes = match read_u32_or_eof(reader)? {
        Some(bytes) => bytes,
        None => {
            return Err(FfenError::InvalidFormat(
                "truncated .ffen stream: missing encrypted chunks".to_string(),
            ));
        }
    };

    let nonce_len = header.base_nonce.len();
    let nonce_offset = nonce_len - 8;
    let mut nonce_buf = [0u8; 24];
    nonce_buf[..nonce_len].copy_from_slice(&header.base_nonce);

    let mut aad_buf = [0u8; 64];
    debug_assert!(header_len + 9 <= aad_buf.len());
    aad_buf[..header_len].copy_from_slice(&header_raw[..header_len]);

    let mut ct_buf = Zeroizing::new(vec![0u8; max_ct_len]);

    loop {
        let ct_len = u32::from_le_bytes(next_len_bytes) as usize;
        if ct_len < AEAD_TAG_LEN || ct_len > max_ct_len {
            return Err(FfenError::InvalidFormat(format!(
                "invalid chunk ciphertext length {ct_len} (expected {AEAD_TAG_LEN}..={max_ct_len})"
            )));
        }

        let chunk_slice = &mut ct_buf[..ct_len];
        read_exact_checked(reader, chunk_slice, "chunk ciphertext")?;

        let lookahead = read_u32_or_eof(reader)?;
        let is_final = lookahead.is_none();

        derive_chunk_nonce_into(
            &header.base_nonce,
            nonce_offset,
            chunk_index,
            &mut nonce_buf[..nonce_len],
        );
        update_chunk_aad(&mut aad_buf, header_len, chunk_index, is_final);
        let aad = &aad_buf[..header_len + 9];

        let pt_len = ct_len - AEAD_TAG_LEN;
        let (pt_buf, tag_slice) = chunk_slice.split_at_mut(pt_len);
        let tag: &[u8; AEAD_TAG_LEN] = (&*tag_slice)
            .try_into()
            .expect("tag_slice length is always AEAD_TAG_LEN");
        aead.decrypt_in_place_detached(&nonce_buf[..nonce_len], aad, pt_buf, tag)?;

        writer.write_all(pt_buf)?;
        plaintext_hasher.update(pt_buf);
        plaintext_bytes = plaintext_bytes
            .checked_add(pt_len as u64)
            .ok_or_else(|| FfenError::Crypto("plaintext length overflow".to_string()))?;

        on_progress(plaintext_bytes);

        match lookahead {
            Some(bytes) => {
                next_len_bytes = bytes;
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| FfenError::InvalidFormat("chunk index overflow".to_string()))?;
                if header.cipher == CipherSuite::Aes256Gcm && chunk_index >= MAX_CHUNKS_AES_GCM {
                    return Err(FfenError::InvalidFormat(
                        "AES-256-GCM stream chunk limit exceeded".to_string(),
                    ));
                }
            }
            None => break,
        }
    }

    let plaintext_sha256: [u8; 32] = plaintext_hasher.finalize().into();

    Ok(DecryptStats {
        header,
        plaintext_bytes,
        plaintext_sha256,
    })
}

/// Verifies a `.ffen` stream by decrypting into `std::io::sink()` while checking all AEAD tags
/// and computing the plaintext SHA-256 digest.
pub fn verify_stream<R: Read>(reader: &mut R, key: &Key256) -> Result<DecryptStats> {
    let mut sink = io::sink();
    decrypt_stream(reader, &mut sink, key, |_| {})
}

fn adaptive_io_buf_capacity(file: &File) -> usize {
    file.metadata()
        .map(|m| m.len().min(IO_BUF_CAPACITY as u64) as usize)
        .unwrap_or(IO_BUF_CAPACITY)
        .clamp(8 * 1024, IO_BUF_CAPACITY)
}

/// Encrypts `src` into `dst` using `DEFAULT_CHUNK_SIZE`.
pub fn encrypt_file(
    src: &Path,
    dst: &Path,
    key: &Key256,
    cipher: CipherSuite,
    layer_kind: LayerKind,
    entry_id: Uuid,
) -> Result<EncryptStats> {
    encrypt_file_with_cancel(src, dst, key, cipher, layer_kind, entry_id, None)
}

/// Decrypts `.ffen` file `src` into `dst`.
///
/// Removes `dst` if decryption fails so partial unverified plaintext is not left behind.
pub fn decrypt_file(src: &Path, dst: &Path, key: &Key256) -> Result<DecryptStats> {
    let src_file = File::open(src)?;
    let buf_cap = adaptive_io_buf_capacity(&src_file);
    let mut reader = BufReader::with_capacity(buf_cap, src_file);
    let mut writer = BufWriter::with_capacity(buf_cap, File::create(dst)?);
    let res = (|| -> Result<DecryptStats> {
        let stats = decrypt_stream(&mut reader, &mut writer, key, |_| {})?;
        writer.flush()?;
        Ok(stats)
    })();
    if res.is_err() {
        drop(writer);
        let _ = std::fs::remove_file(dst);
    }
    res
}

/// Verifies a `.ffen` file on disk without writing plaintext output.
pub fn verify_file(path: &Path, key: &Key256) -> Result<DecryptStats> {
    verify_file_with_cancel(path, key, None)
}

enum AeadCipher {
    Aes256Gcm(Box<Aes256Gcm>),
    XChaCha20Poly1305(XChaCha20Poly1305),
}

impl AeadCipher {
    fn new(suite: CipherSuite, key: &Key256) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => {
                Self::Aes256Gcm(Box::new(Aes256Gcm::new(key.as_bytes().into())))
            }
            CipherSuite::XChaCha20Poly1305 => {
                Self::XChaCha20Poly1305(XChaCha20Poly1305::new(key.as_bytes().into()))
            }
        }
    }

    fn encrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        match self {
            Self::Aes256Gcm(c) => c
                .encrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buffer)
                .map(Into::into)
                .map_err(|_| FfenError::Crypto("AES-256-GCM encryption failed".to_string())),
            Self::XChaCha20Poly1305(c) => c
                .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer)
                .map(Into::into)
                .map_err(|_| FfenError::Crypto("XChaCha20-Poly1305 encryption failed".to_string())),
        }
    }

    fn decrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        match self {
            Self::Aes256Gcm(c) => c
                .decrypt_in_place_detached(AesNonce::from_slice(nonce), aad, buffer, tag.into())
                .map_err(|_| FfenError::AuthenticationFailed),
            Self::XChaCha20Poly1305(c) => c
                .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer, tag.into())
                .map_err(|_| FfenError::AuthenticationFailed),
        }
    }
}

struct HashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<'a, W: Write> HashingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes_written = self
            .bytes_written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| FfenError::Crypto("ciphertext length overflow".to_string()))?;
        Ok(())
    }

    fn finish(self) -> (u64, [u8; 32]) {
        (self.bytes_written, self.hasher.finalize().into())
    }
}

fn validate_chunk_size(chunk_size: u32) -> Result<()> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(FfenError::InvalidFormat(format!(
            "invalid chunk size {chunk_size} (must be 1..={MAX_CHUNK_SIZE})"
        )));
    }
    Ok(())
}

/// Derives a per-chunk nonce in place by XORing `chunk_index` (little-endian) into the last 8 bytes of `base_nonce`.
/// Assumes `out[..nonce_offset]` already holds `base_nonce[..nonce_offset]`.
#[inline]
fn derive_chunk_nonce_into(
    base_nonce: &[u8],
    nonce_offset: usize,
    chunk_index: u64,
    out: &mut [u8],
) {
    let idx_bytes = chunk_index.to_le_bytes();
    for i in 0..8 {
        out[nonce_offset + i] = base_nonce[nonce_offset + i] ^ idx_bytes[i];
    }
}

/// Updates the per-chunk AAD tail in place: `header_bytes || chunk_index (u64 LE) || is_final (u8)`.
/// Assumes `aad_buf[..header_len]` already holds `header_bytes`.
#[inline]
fn update_chunk_aad(aad_buf: &mut [u8], header_len: usize, chunk_index: u64, is_final: bool) {
    aad_buf[header_len..header_len + 8].copy_from_slice(&chunk_index.to_le_bytes());
    aad_buf[header_len + 8] = u8::from(is_final);
}

/// Reads up to `buf.len()` bytes, looping through short reads and `ErrorKind::Interrupted`,
/// stopping only when `buf` is full or EOF is reached.
fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(total)
}

/// Reads exactly `buf.len()` bytes, mapping `UnexpectedEof` to `FfenError::InvalidFormat`.
fn read_exact_checked<R: Read>(reader: &mut R, buf: &mut [u8], label: &str) -> Result<()> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(FfenError::InvalidFormat(
            format!("unexpected EOF while reading {label}"),
        )),
        Err(e) => Err(e.into()),
    }
}

/// Reads a 4-byte chunk length prefix, returning `Ok(None)` on clean EOF (0 bytes),
/// `Ok(Some([u8; 4]))` on 4 bytes, or `Err(InvalidFormat)` on a partial 1..3 byte read.
fn read_u32_or_eof<R: Read>(reader: &mut R) -> Result<Option<[u8; 4]>> {
    let mut buf = [0u8; 4];
    let n = read_chunk(reader, &mut buf)?;
    match n {
        0 => Ok(None),
        4 => Ok(Some(buf)),
        _ => Err(FfenError::InvalidFormat(format!(
            "truncated chunk length prefix ({n} bytes)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn cancellation_interrupts_multichunk_streams() {
        for cipher in [CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305] {
            let key = Key256::generate();
            let payload = vec![42u8; 8192];
            let cancel = AtomicBool::new(false);
            let mut encrypted = Vec::new();
            let result = encrypt_stream_with_cancel(
                &mut Cursor::new(&payload),
                &mut encrypted,
                &key,
                cipher,
                LayerKind::File,
                Uuid::new_v4(),
                1024,
                |_| cancel.store(true, Ordering::SeqCst),
                Some(&cancel),
            );
            assert!(matches!(result, Err(FfenError::Cancelled)));
            encrypted.clear();
            encrypt_stream(
                &mut Cursor::new(&payload),
                &mut encrypted,
                &key,
                cipher,
                LayerKind::File,
                Uuid::new_v4(),
                1024,
                |_| {},
            )
            .unwrap();
            cancel.store(false, Ordering::SeqCst);
            let mut plaintext = Vec::new();
            let result = decrypt_stream_with_cancel(
                &mut Cursor::new(&encrypted),
                &mut plaintext,
                &key,
                |_| cancel.store(true, Ordering::SeqCst),
                Some(&cancel),
            );
            assert!(matches!(result, Err(FfenError::Cancelled)));
            assert!(plaintext.len() < payload.len());
        }
    }

    fn roundtrip_case(cipher: CipherSuite, layer: LayerKind, payload: &[u8], chunk_size: u32) {
        let key = Key256::generate();
        let entry_id = Uuid::new_v4();

        let mut encrypted = Vec::new();
        let mut enc_progress = Vec::new();
        let enc_stats = encrypt_stream(
            &mut Cursor::new(payload),
            &mut encrypted,
            &key,
            cipher,
            layer,
            entry_id,
            chunk_size,
            |n| enc_progress.push(n),
        )
        .expect("encrypt_stream should succeed");

        assert_eq!(enc_stats.header.version, EVAULT_VERSION);
        assert_eq!(enc_stats.header.cipher, cipher);
        assert_eq!(enc_stats.header.layer_kind, layer);
        assert_eq!(enc_stats.header.chunk_size, chunk_size);
        assert_eq!(enc_stats.header.entry_id, entry_id);
        assert_eq!(enc_stats.header.base_nonce.len(), cipher.nonce_len());
        assert_eq!(enc_stats.plaintext_bytes, payload.len() as u64);
        assert_eq!(enc_stats.ciphertext_bytes, encrypted.len() as u64);
        assert_eq!(*enc_progress.last().unwrap(), payload.len() as u64);

        let expected_ct_hash: [u8; 32] = Sha256::digest(&encrypted).into();
        assert_eq!(enc_stats.ciphertext_sha256, expected_ct_hash);

        let mut decrypted = Vec::new();
        let mut dec_progress = Vec::new();
        let dec_stats = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &key, |n| {
            dec_progress.push(n)
        })
        .expect("decrypt_stream should succeed");

        assert_eq!(decrypted, payload);
        assert_eq!(dec_stats.header, enc_stats.header);
        assert_eq!(dec_stats.plaintext_bytes, payload.len() as u64);
        assert_eq!(dec_stats.plaintext_sha256, enc_stats.plaintext_sha256);
        assert_eq!(*dec_progress.last().unwrap(), payload.len() as u64);

        let ver_stats = verify_stream(&mut Cursor::new(&encrypted), &key)
            .expect("verify_stream should succeed");
        assert_eq!(ver_stats.header, enc_stats.header);
        assert_eq!(ver_stats.plaintext_bytes, enc_stats.plaintext_bytes);
        assert_eq!(ver_stats.plaintext_sha256, enc_stats.plaintext_sha256);
    }

    #[test]
    fn roundtrip_aes256gcm_empty_single_and_multichunk() {
        let chunk_size = 64;
        // Empty payload
        roundtrip_case(CipherSuite::Aes256Gcm, LayerKind::File, &[], chunk_size);
        // Single chunk (< chunk_size)
        roundtrip_case(
            CipherSuite::Aes256Gcm,
            LayerKind::File,
            b"hello ffen aes-256-gcm",
            chunk_size,
        );
        // Exact single chunk boundary
        let exact_one: Vec<u8> = (0..64).map(|i| i as u8).collect();
        roundtrip_case(
            CipherSuite::Aes256Gcm,
            LayerKind::FolderContainer,
            &exact_one,
            chunk_size,
        );
        // Multi-chunk across boundaries (exact multiple and non-multiple)
        let exact_multi: Vec<u8> = (0..192).map(|i| (i % 251) as u8).collect();
        roundtrip_case(
            CipherSuite::Aes256Gcm,
            LayerKind::FolderContainer,
            &exact_multi,
            chunk_size,
        );
        let ragged_multi: Vec<u8> = (0..215).map(|i| ((i * 7) % 256) as u8).collect();
        roundtrip_case(
            CipherSuite::Aes256Gcm,
            LayerKind::File,
            &ragged_multi,
            chunk_size,
        );
    }

    #[test]
    fn roundtrip_xchacha20poly1305_empty_single_and_multichunk() {
        let chunk_size = 64;
        // Empty payload
        roundtrip_case(
            CipherSuite::XChaCha20Poly1305,
            LayerKind::OuterWrapper,
            &[],
            chunk_size,
        );
        // Single chunk
        roundtrip_case(
            CipherSuite::XChaCha20Poly1305,
            LayerKind::OuterWrapper,
            b"hello ffen xchacha20-poly1305",
            chunk_size,
        );
        // Exact single chunk boundary
        let exact_one: Vec<u8> = (0..64).map(|i| (255 - i) as u8).collect();
        roundtrip_case(
            CipherSuite::XChaCha20Poly1305,
            LayerKind::OuterWrapper,
            &exact_one,
            chunk_size,
        );
        // Multi-chunk across boundaries
        let ragged_multi: Vec<u8> = (0..300).map(|i| ((i * 13) % 256) as u8).collect();
        roundtrip_case(
            CipherSuite::XChaCha20Poly1305,
            LayerKind::OuterWrapper,
            &ragged_multi,
            chunk_size,
        );
    }

    #[test]
    fn tamper_flipped_ciphertext_byte_detected() {
        for cipher in [CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305] {
            let key = Key256::generate();
            let payload = vec![0xABu8; 200];
            let mut encrypted = Vec::new();
            encrypt_stream(
                &mut Cursor::new(&payload),
                &mut encrypted,
                &key,
                cipher,
                LayerKind::File,
                Uuid::new_v4(),
                64,
                |_| {},
            )
            .unwrap();

            // Flip a byte in the last chunk's ciphertext/tag
            let last = encrypted.len() - 1;
            encrypted[last] ^= 0x01;

            let err = verify_stream(&mut Cursor::new(&encrypted), &key).unwrap_err();
            assert!(matches!(err, FfenError::AuthenticationFailed));
        }
    }

    #[test]
    fn tamper_flipped_header_byte_detected() {
        for cipher in [CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305] {
            let key = Key256::generate();
            let payload = b"header integrity check payload";
            let mut encrypted = Vec::new();
            encrypt_stream(
                &mut Cursor::new(payload),
                &mut encrypted,
                &key,
                cipher,
                LayerKind::File,
                Uuid::new_v4(),
                64,
                |_| {},
            )
            .unwrap();

            // Flip a byte inside the EntryId field (offset 11..27) so header still parses cleanly
            // but AAD verification MUST reject it.
            let mut tampered_uuid = encrypted.clone();
            tampered_uuid[15] ^= 0x80;
            let err = verify_stream(&mut Cursor::new(&tampered_uuid), &key).unwrap_err();
            assert!(matches!(err, FfenError::AuthenticationFailed));

            // Flip a magic byte -> rejected as InvalidFormat
            let mut tampered_magic = encrypted.clone();
            tampered_magic[0] ^= 0xFF;
            let err = verify_stream(&mut Cursor::new(&tampered_magic), &key).unwrap_err();
            assert!(matches!(err, FfenError::InvalidFormat(_)));
        }
    }

    #[test]
    fn tamper_truncated_file_detected() {
        let key = Key256::generate();
        let payload = vec![0x42u8; 200]; // 4 chunks at chunk_size = 64
        let mut encrypted = Vec::new();
        let stats = encrypt_stream(
            &mut Cursor::new(&payload),
            &mut encrypted,
            &key,
            CipherSuite::Aes256Gcm,
            LayerKind::File,
            Uuid::new_v4(),
            64,
            |_| {},
        )
        .unwrap();

        let header_len = stats.header.to_bytes().unwrap().len();
        let first_chunk_frame_len = 4 + 64 + AEAD_TAG_LEN;

        // 1. Truncated cleanly right after the first chunk (missing remaining chunks):
        //    chunk 0 was encrypted with is_final=0, so decrypting it as final MUST fail auth.
        let truncated_at_chunk_boundary = &encrypted[..header_len + first_chunk_frame_len];
        let err = verify_stream(&mut Cursor::new(truncated_at_chunk_boundary), &key).unwrap_err();
        assert!(matches!(err, FfenError::AuthenticationFailed));

        // 2. Truncated mid-chunk
        let truncated_mid = &encrypted[..encrypted.len() - 5];
        assert!(verify_stream(&mut Cursor::new(truncated_mid), &key).is_err());

        // 3. Truncated right after header (0 chunks)
        let truncated_header_only = &encrypted[..header_len];
        let err = verify_stream(&mut Cursor::new(truncated_header_only), &key).unwrap_err();
        assert!(matches!(err, FfenError::InvalidFormat(_)));
    }

    #[test]
    fn tamper_wrong_key_detected() {
        for cipher in [CipherSuite::Aes256Gcm, CipherSuite::XChaCha20Poly1305] {
            let key1 = Key256::generate();
            let key2 = Key256::generate();
            let payload = b"secret data for key1 only";
            let mut encrypted = Vec::new();
            encrypt_stream(
                &mut Cursor::new(payload),
                &mut encrypted,
                &key1,
                cipher,
                LayerKind::File,
                Uuid::new_v4(),
                64,
                |_| {},
            )
            .unwrap();

            let err = verify_stream(&mut Cursor::new(&encrypted), &key2).unwrap_err();
            assert!(matches!(err, FfenError::AuthenticationFailed));
        }
    }

    #[test]
    fn file_helpers_and_header_read_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ffen_crypto_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let src = dir.join("plain.bin");
        let enc = dir.join("plain.ffen");
        let dec = dir.join("restored.bin");

        let data: Vec<u8> = (0..1024 * 300).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();

        let key = Key256::generate();
        let entry_id = Uuid::new_v4();

        let enc_stats = encrypt_file(
            &src,
            &enc,
            &key,
            CipherSuite::XChaCha20Poly1305,
            LayerKind::OuterWrapper,
            entry_id,
        )
        .unwrap();

        let parsed_header = read_evault_header(&enc).unwrap();
        assert_eq!(parsed_header, enc_stats.header);

        let ver_stats = verify_file(&enc, &key).unwrap();
        assert_eq!(ver_stats.plaintext_sha256, enc_stats.plaintext_sha256);
        assert_eq!(ver_stats.plaintext_bytes, data.len() as u64);

        let dec_stats = decrypt_file(&enc, &dec, &key).unwrap();
        assert_eq!(dec_stats.plaintext_sha256, enc_stats.plaintext_sha256);
        assert_eq!(std::fs::read(&dec).unwrap(), data);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cipher_and_layer_conversions_and_key_debug() {
        assert_eq!(CipherSuite::Aes256Gcm.as_str(), "AES-256-GCM");
        assert_eq!(
            CipherSuite::XChaCha20Poly1305.as_str(),
            "XChaCha20-Poly1305"
        );
        assert_eq!(CipherSuite::from_u8(1).unwrap(), CipherSuite::Aes256Gcm);
        assert_eq!(
            CipherSuite::from_u8(2).unwrap(),
            CipherSuite::XChaCha20Poly1305
        );
        assert!(CipherSuite::from_u8(99).is_err());

        assert_eq!(LayerKind::from_u8(1).unwrap(), LayerKind::File);
        assert_eq!(LayerKind::from_u8(2).unwrap(), LayerKind::FolderContainer);
        assert_eq!(LayerKind::from_u8(3).unwrap(), LayerKind::OuterWrapper);
        assert!(LayerKind::from_u8(0).is_err());

        let key = Key256::from_bytes([0x5Au8; 32]);
        assert_eq!(key.as_bytes(), &[0x5Au8; 32]);
        assert_eq!(format!("{key:?}"), "Key256([REDACTED])");
    }

    #[test]
    fn tamper_chunk_delete_reorder_duplicate_cross_file_and_trailing_data() {
        let key = Key256::generate();
        let chunk_size: u32 = 1024;
        let payload_a = vec![0x41u8; 3 * chunk_size as usize];
        let payload_b = vec![0x42u8; 3 * chunk_size as usize];

        let mut enc_a = Vec::new();
        let stats_a = encrypt_stream(
            &mut Cursor::new(&payload_a),
            &mut enc_a,
            &key,
            CipherSuite::Aes256Gcm,
            LayerKind::File,
            Uuid::new_v4(),
            chunk_size,
            |_| {},
        )
        .expect("encrypt A");

        let mut enc_b = Vec::new();
        let _stats_b = encrypt_stream(
            &mut Cursor::new(&payload_b),
            &mut enc_b,
            &key,
            CipherSuite::Aes256Gcm,
            LayerKind::File,
            Uuid::new_v4(),
            chunk_size,
            |_| {},
        )
        .expect("encrypt B");

        let header_len = stats_a.header.to_bytes().unwrap().len();
        let frame_len = 4 + chunk_size as usize + AEAD_TAG_LEN;
        assert_eq!(enc_a.len(), header_len + 3 * frame_len);

        let header_a = &enc_a[..header_len];
        let c0 = &enc_a[header_len..header_len + frame_len];
        let c1 = &enc_a[header_len + frame_len..header_len + 2 * frame_len];
        let c2 = &enc_a[header_len + 2 * frame_len..header_len + 3 * frame_len];
        let b1 = &enc_b[header_len + frame_len..header_len + 2 * frame_len];

        let verify_bytes = |bytes: &[u8]| verify_stream(&mut Cursor::new(bytes), &key);

        // 1. Drop middle chunk
        let mut drop_mid = Vec::new();
        drop_mid.extend_from_slice(header_a);
        drop_mid.extend_from_slice(c0);
        drop_mid.extend_from_slice(c2);
        assert!(matches!(
            verify_bytes(&drop_mid),
            Err(FfenError::AuthenticationFailed)
        ));

        // 2. Drop final chunk (truncates stream; c1 was encrypted with is_final=false)
        let mut drop_last = Vec::new();
        drop_last.extend_from_slice(header_a);
        drop_last.extend_from_slice(c0);
        drop_last.extend_from_slice(c1);
        assert!(matches!(
            verify_bytes(&drop_last),
            Err(FfenError::AuthenticationFailed)
        ));

        // 3. Reorder chunks (swap c0 and c1)
        let mut reordered = Vec::new();
        reordered.extend_from_slice(header_a);
        reordered.extend_from_slice(c1);
        reordered.extend_from_slice(c0);
        reordered.extend_from_slice(c2);
        assert!(matches!(
            verify_bytes(&reordered),
            Err(FfenError::AuthenticationFailed)
        ));

        // 4. Duplicate chunk c0
        let mut duplicated = Vec::new();
        duplicated.extend_from_slice(header_a);
        duplicated.extend_from_slice(c0);
        duplicated.extend_from_slice(c0);
        duplicated.extend_from_slice(c1);
        duplicated.extend_from_slice(c2);
        assert!(matches!(
            verify_bytes(&duplicated),
            Err(FfenError::AuthenticationFailed)
        ));

        // 5. Cross-file chunk injection (replace c1 with b1 encrypted under same key)
        let mut cross_file = Vec::new();
        cross_file.extend_from_slice(header_a);
        cross_file.extend_from_slice(c0);
        cross_file.extend_from_slice(b1);
        cross_file.extend_from_slice(c2);
        assert!(matches!(
            verify_bytes(&cross_file),
            Err(FfenError::AuthenticationFailed)
        ));

        // 6. Trailing bytes appended after final chunk
        let mut trailing_short = enc_a.clone();
        trailing_short.extend_from_slice(&[0xDE, 0xAD]);
        assert!(verify_bytes(&trailing_short).is_err());

        let mut trailing_frame = enc_a.clone();
        trailing_frame.extend_from_slice(c2);
        assert!(matches!(
            verify_bytes(&trailing_frame),
            Err(FfenError::AuthenticationFailed)
        ));

        // 7. Malformed chunk_size in header (0 and > MAX_CHUNK_SIZE)
        let mut bad_zero = enc_a.clone();
        bad_zero[7..11].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            verify_bytes(&bad_zero),
            Err(FfenError::InvalidFormat(_))
        ));

        let mut bad_huge = enc_a.clone();
        bad_huge[7..11].copy_from_slice(&(MAX_CHUNK_SIZE + 1).to_le_bytes());
        assert!(matches!(
            verify_bytes(&bad_huge),
            Err(FfenError::InvalidFormat(_))
        ));
    }
}
