# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

> **Audit Status:** This project has **not** undergone an independent third-party cryptographic or security audit. Do not treat it as an audited security product.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository. Include:

- Affected version / commit hash and operating system
- Reproduction steps or proof-of-concept input
- Expected vs. actual behavior and impact assessment

We aim to acknowledge reports within 7 days and coordinate a fix before public disclosure.

---

## Threat Model & Limitations

### Filesystem safety

- Original deletion is authorized only for a successfully encrypted source. Immediately before deletion, its file list, sizes, timestamps and SHA-256 contents are checked again. Delayed GUI deletion also checks that the corresponding vault still matches the verified ciphertext. A changed or missing source/vault is retained instead of deleted.
- Keystore writes and imports take an OS lock on a persistent `.lock` sidecar. Saves and backup exports also compare the on-disk revision with the instance that was unlocked; stale instances must be locked and unlocked again. Atomic replacement alone is not treated as concurrency protection. Keep sidecar files in place; their locks are released automatically by the OS.
- Decryption stages files in an owner-only workspace on the output filesystem (Unix mode `0700`; protected owner/SYSTEM Windows DACL). Files are verified and flushed before an atomic publication that refuses to replace an existing destination. Existing folders are not merged. Output symlinks and Windows reparse points are rejected.
- Temporary workspaces carry OS-locked ownership markers. Starting a new operation in the same workspace root removes abandoned workspaces and preserves workspaces still held by another process. Encryption/inspection workspaces live below the user's temporary directory; decryption workspaces live in the selected output directory. Force termination can leave plaintext until that root is used again. Cleanup is ordinary deletion, with the storage limitations below.
- Encryption, decryption, verification, hashing, archive transport, previews and watch-folder encryption check cancellation during reads. Quick lock requests cancel the active task and discard queued operations before locking. Background progress does not reset the inactivity timer. Filesystem syscalls already in progress and secure wiping are not forcibly interrupted.
- These checks protect normal application operations. They do not provide a filesystem snapshot or protection against a malicious process running as the same user that continuously swaps paths or writes files during deletion. Avoid editing source files while destructive cleanup is running.

### What `ffen` Protects Against
- **Confidentiality & integrity at rest:** Files and folders are encrypted with per-file random 256-bit keys (`AES-256-GCM`) and container/outer keys (`AES-256-GCM` / `XChaCha20-Poly1305`) using authenticated chunked streams.
- **Ciphertext tampering:** Header modification, chunk deletion, reordering, duplication, cross-file chunk substitution, truncation, and trailing bytes are rejected via per-chunk AEAD authentication (`header_bytes || chunk_index || is_final`).
- **Malicious archive / path inputs:** Decryption rejects path traversal (`..`), absolute paths, symlinks/non-regular tar entries, Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), Alternate Data Streams (`:`), trailing dots/spaces, and duplicate/case-colliding paths.
- **Keystore tampering:** `keystore.ffen.db` enforces Argon2id parameter bounds (`m_cost`, `t_cost`, `p_cost`) and validates AEAD tags on both wrapped DEK slots and the encrypted key catalog.

### Known Limitations & Out-of-Scope Threats
1. **Compromised or unlocked host:** While unlocked, `DB_KEY` and decrypted key records reside in process memory. Malware running with the same OS user privileges, debuggers, memory dumps, or OS swap/hibernation files may read in-memory secrets. Although `ffen` uses `Zeroizing` / `ZeroizeOnDrop` on key buffers, copies created by third-party libraries, allocators, or OS paging cannot be guaranteed to be erased.
2. **Central Keystore dependency:** `.ffen` vaults cannot be decrypted without the corresponding `keystore.ffen.db` (or a backup of it) and either the master password or recovery key. Always maintain offline backups of `keystore.ffen.db` and your recovery key.
3. **Offline brute-force against stolen Keystore:** If an attacker obtains `keystore.ffen.db`, they can mount offline password-guessing attacks limited only by the Argon2id parameters (`64 MiB`, `t=3`, `p=1` by default) and the entropy of your master password. Use a strong, unique master password.
4. **Key rotation vs. historical backups:** Changing the master password or rotating the recovery key invalidates the previous credential on the **latest** `keystore.ffen.db`, but **cannot** retroactively revoke credentials inside previously exported keystore backups. Furthermore, if an individual file/folder data key was ever compromised, changing the master password alone does not protect already-encrypted `.ffen` files — you must re-encrypt them with fresh keys.
5. **Secure Wipe on modern storage:** Overwriting files (1 random pass + 1 zero pass) before deletion does **not** guarantee physical erasure on SSDs (wear-leveling, over-provisioning, TRIM), journaling/copy-on-write filesystems (NTFS, APFS, Btrfs, ZFS), OS shadow copies/snapshots, or cloud/backup sync folders. If overwriting fails, `ffen` reports an error and does not silently fall back to plain deletion.
6. **Clipboard exposure:** Copying the recovery key excludes it from Windows Clipboard History and Cloud Sync (where supported) and clears the clipboard after 30 seconds if unchanged, but other local applications listening to clipboard events during those 30 seconds could still read it.
