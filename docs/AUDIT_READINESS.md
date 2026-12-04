# Security Audit Readiness Guide

> **Audit Status:** `ffen` has **not** yet undergone an independent third-party security audit. This document provides an inventory of cryptographic primitives, `unsafe` code, fuzz harnesses, and verification commands to support future audits.

---

## 1. Cryptographic Primitives Inventory

| Purpose | Algorithm / Construction | Crate | Module |
|---|---|---|---|
| Master KDF | `Argon2id` v0x13 (64 MiB floor, dynamically calibrated up to 256 MiB / `t=6`) | `argon2` 0.5 | `src/keystore.rs`, `src/pipeline/standalone.rs` |
| Layer 1 & 2 AEAD | `AES-256-GCM` (chunked stream, 256 KiB default chunk, nonce XOR counter, AAD = `header \|\| chunk_idx \|\| is_final`) | `aes-gcm` 0.10 | `src/crypto.rs` |
| Layer 3 & Standalone AEAD | `XChaCha20-Poly1305` (192-bit nonce, same per-chunk AAD binding) | `chacha20poly1305` 0.10 | `src/crypto.rs` |
| Integrity Digest | `SHA-256` (plaintext digest verified on decrypt & pre-deletion snapshot) | `sha2` 0.10 | `src/crypto.rs`, `src/pipeline/wipe.rs` |
| CSPRNG | OS CSPRNG (`OsRng`) for keys, nonces, salts, and wipe pass | `rand` 0.8 | `src/crypto.rs`, `src/keystore.rs` |
| Memory Zeroization | `Zeroizing<T>`, `ZeroizeOnDrop`, explicit `.zeroize()` on lock/drop | `zeroize` 1.8 | `src/crypto.rs`, `src/keystore.rs`, `src/ui/auth.rs`, `src/worker/mod.rs` |

---

## 2. `unsafe` Code Audit Surface

All `unsafe` code in the entire repository is strictly isolated to **`src/secure_fs.rs`** (0 `unsafe` blocks in `crypto.rs`, `keystore.rs`, `pipeline/`, `worker/`, `config.rs`, or `ui/`):

| Location | OS API | Purpose & Invariant |
|---|---|---|
| `src/secure_fs.rs` (`user_tag`) | POSIX `geteuid(2)` | Per-user temporary staging namespace; no pointers/arguments. |
| `src/secure_fs.rs` (`publish_new`, Linux) | `renameat2(AT_FDCWD, ..., RENAME_NOREPLACE)` | Atomic no-overwrite publication; NUL-terminated `CString`s live across call. |
| `src/secure_fs.rs` (`publish_new`, macOS) | `renamex_np(..., RENAME_EXCL)` | Atomic no-overwrite publication; NUL-terminated `CString`s live across call. |
| `src/secure_fs.rs` (`windows::create_private_dir`) | `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateDirectoryW`, `LocalFree` | Protected owner+SYSTEM DACL on staging directories; descriptor freed on all success paths. |
| `src/secure_fs.rs` (`windows::publish_new`) | `MoveFileExW(..., MOVEFILE_WRITE_THROUGH)` | Atomic no-replace publication; NUL-terminated UTF-16 buffers. |
| `src/secure_fs.rs` (`windows::available_disk_space`) | `GetDiskFreeSpaceExW` | Pre-flight disk space check; NUL-terminated UTF-16 path and valid aligned `u64` out-pointers. |

---

## 3. Fuzzing & Compatibility Verification

- **Parser & Stream Fuzzing:** `tests/fuzz_parsers.rs` runs deterministic pseudo-random + structural mutation fuzzing over:
  1. `EvaultHeader` binary parser
  2. AEAD chunked stream decrypt & verify (truncation, reordering, bitflips, trailing bytes)
  3. `keystore.ffen.db` JSON envelope & Argon2id bounds validator
  4. Full `inspect_vault` & `decrypt_vault` pipeline against corrupted archives
- **Frozen Format Compatibility:** `tests/compat_fixtures.rs` validates decryption and health checks against frozen v1 `.ffen` (2-layer & 3-layer) and `.evault` fixtures in `tests/fixtures/v1/`.

### Reproducible Verification Commands

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
cargo deny check advisories bans licenses sources
```
