# `.ffen` Binary & Keystore Format Specification (v1)

This document describes the wire format of `.ffen` encrypted streams and the `keystore.ffen.db` JSON envelope. All multi-byte integers in `.ffen` binary streams are **little-endian (LE)**.

---

## 1. `.ffen` Binary Stream Format (`EVAULT_VERSION = 1`)

Every encrypted layer (Layer 1 `File`, Layer 2 `FolderContainer`, Layer 3 `OuterWrapper`) uses the same self-describing chunked AEAD stream format.

### 1.1 Header Layout (40 or 52 bytes)

| Offset | Size (bytes) | Field | Type / Values |
|---:|---:|---|---|
| 0 | 4 | `magic` | ASCII `b"FFEN"` (`0x46 0x46 0x45 0x4E`) |
| 4 | 1 | `version` | `u8` (`1`) |
| 5 | 1 | `cipher` | `1` = `AES-256-GCM`, `2` = `XChaCha20-Poly1305` |
| 6 | 1 | `layer_kind` | `1` = `File`, `2` = `FolderContainer`, `3` = `OuterWrapper` |
| 7 | 4 | `chunk_size` | `u32` LE (`1..=67_108_864`, default `262_144` = 256 KiB) |
| 11 | 16 | `entry_id` | 128-bit UUID (big-endian RFC 4122 bytes) |
| 27 | 1 | `nonce_len` | `12` for `AES-256-GCM`, `24` for `XChaCha20-Poly1305` |
| 28 | `nonce_len` | `base_nonce` | Random CSPRNG base nonce (`OsRng`) |

### 1.2 Chunk Sequence

Immediately following the header is a sequence of 1 or more authenticated chunks (an empty plaintext produces 1 final chunk with `0` plaintext bytes and a 16-byte AEAD tag):

| Field | Size (bytes) | Description |
|---|---|---|
| `ct_len` | 4 (`u32` LE) | Byte length of `ciphertext \|\| tag`. Must satisfy `16 <= ct_len <= chunk_size + 16`. |
| `ciphertext` | `ct_len - 16` | Encrypted plaintext bytes for this chunk. |
| `tag` | 16 | AEAD authentication tag. |

### 1.3 Nonce Derivation & Per-Chunk AAD

- **Chunk index:** `chunk_index: u64`, starting at `0` and incrementing by `1` per chunk. For `AES-256-GCM`, `chunk_index` is bounded to `< 2^32 - 1` (`MAX_CHUNKS_AES_GCM`) to remain safely within NIST SP 800-38D limits.
- **Per-chunk nonce:** Derived by XORing `chunk_index.to_le_bytes()` into the last 8 bytes of `base_nonce`.
- **Per-chunk AAD:** `raw_header_bytes || chunk_index (u64 LE) || is_final (u8: 0 or 1)`.
  - Binding the full raw header, chunk index, and finality flag prevents header tampering, chunk reordering, deletion, duplication, truncation, trailing-chunk injection, and cross-file chunk substitution.

### 1.4 Nested Vault Layers

- **Single file (2-layer `.ffen`):**
  1. Layer 1 (`File`, `AES-256-GCM`, unique `FEK`): encrypts original file → `<file_uuid>.enc`.
  2. Layer 2 (`FolderContainer`, `AES-256-GCM`, `DEK_1`): packs `manifest.json` + `<file_uuid>.enc` into a flat GNU `tar` stream and encrypts → `<name>_<short_uuid>.ffen`.
- **Folder (3-layer `.ffen`):**
  1. Layer 1 (`File`, `AES-256-GCM`, per-file `FEK_i`): encrypts each file → `<file_uuid>.enc`.
  2. Layer 2 (`FolderContainer`, `AES-256-GCM`, `DEK_1`): packs `manifest.json` + all `<file_uuid>.enc` into a flat GNU `tar` stream → `<folder_uuid>.ffen`.
  3. Layer 3 (`OuterWrapper`, `XChaCha20-Poly1305`, `DEK_outer`): packs `outer_manifest.json` + `<folder_uuid>.ffen` into a flat GNU `tar` stream → `<folder>_<short_uuid>.ffen`.

---

## 2. Keystore Envelope Format (`FFEN_KEYSTORE_V1`)

`keystore.ffen.db` is a UTF-8 JSON envelope updated atomically via same-directory temp file + `sync_all()` + `rename` under an OS-locked `<db>.lock` sidecar (maximum accepted file size: 64 MiB):

- `magic`: `"FFEN_KEYSTORE_V1"`
- `schema_version`: optional `u32` (`0` for legacy v1 envelopes, `2` for header-bound envelopes)
- `header_bound_aad`: optional `bool` — when `true`, the payload AAD is `"FFEN_KEYSTORE_V1:payload_bound:" || SHA-256(canonical header fields)` to prevent cross-slot rollback/splicing; when absent/`false`, legacy AAD `"FFEN_KEYSTORE_V1:payload"` is used for v1 compatibility.
- `argon2_salt_hex`, `recovery_salt_hex`: 16-byte random salts (32 hex chars). Master and recovery KEKs are derived via `Argon2id v0x13` (32-byte output); recovery key input is the raw 32-byte value decoded from the uppercase hyphenated hex string (`XXXXXXXX-XXXXXXXX-...`).
- `argon2_m_cost`: KiB memory cost — default `65536` (64 MiB), validated range `[16384, 1048576]`
- `argon2_t_cost`: iterations — default `3`, validated range `[2, 32]`
- `argon2_p_cost`: parallelism — default `1`, validated range `[1, 16]` (with `m_cost >= 8 * p_cost`)
- `recovery_kdf_params`: optional `{ m_cost, t_cost, p_cost }` object allowing independent KDF parameters for the recovery slot when the master KDF is upgraded.
- `master_wrapped_dek_nonce_hex`, `recovery_wrapped_dek_nonce_hex`: 12-byte AES-256-GCM nonces (24 hex chars)
- `master_wrapped_dek_ct_hex`, `recovery_wrapped_dek_ct_hex`: 48-byte ciphertexts (32-byte `DB_KEY` + 16-byte tag), authenticated with AAD `FFEN_KEYSTORE_V1:master_dek` and `FFEN_KEYSTORE_V1:recovery_dek`
- `payload_nonce_hex`, `payload_ct_hex`: AES-256-GCM encrypted JSON map of `Uuid -> KeyRecord` (`{ id, kind, algorithm, original_name, original_rel_path, key_hex, nonce_hex, plaintext_sha256, created_at, parent_id, vault_path, children }`)

---

## 3. Container Manifest Schemas & Optional Compression

- **Optional gzip compression:** Layer 2 (`FolderContainer`) TAR streams may optionally be gzip-compressed (`0x1F 0x8B` magic) prior to AEAD encryption; decryptors transparently detect gzip magic on the authenticated plaintext stream.
- **`manifest.json`** (always the first TAR entry in `FolderContainer`):
  - `{ version: 1, root_name, is_single_file, entries: [{ entry_id, enc_filename, rel_path, plaintext_size, plaintext_sha256 }], empty_dirs: [...] }`
- **`outer_manifest.json`** (always the first TAR entry in `OuterWrapper`):
  - `{ version: 1, inner_vault_id, inner_vault_filename, root_name }`

---

## 4. Standalone Passphrase Format (`FFENP1`, `.ffenp`)

Keystore-independent single-file vault encrypted directly from a passphrase:

| Offset | Size (bytes) | Field | Type / Values |
|---:|---:|---|---|
| 0 | 6 | `magic` | ASCII `b"FFENP1"` |
| 6 | 4 | `m_cost` | `u32` LE Argon2id memory cost (KiB, validated `[16384, 1048576]`) |
| 10 | 4 | `t_cost` | `u32` LE Argon2id iterations (validated `[2, 32]`) |
| 14 | 4 | `p_cost` | `u32` LE Argon2id parallelism (validated `[1, 16]`) |
| 18 | 16 | `salt` | 16-byte CSPRNG salt |
| 34 | var | `stream` | Standard `FFEN` v1 chunked `XChaCha20-Poly1305` stream (`LayerKind::File`) keyed by `Argon2id v0x13(passphrase, salt)` |
