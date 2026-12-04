# Changelog

All notable changes to `ffen` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## Format Compatibility Matrix

| App Version | `.ffen` Stream Format | Keystore Format | Standalone Format | Legacy `.evault` |
|---|---|---|---|---|
| `0.1.x` | `FFEN` v1 (`EVAULT_VERSION = 1`) | `FFEN_KEYSTORE_V1` | `FFENP1` (`.ffenp`) | Read / Decrypt |

---

## [Unreleased]

### Added
- **Headless CLI & Recovery Tool (`ffen-cli`)**: Full command-line interface (`init`, `list`, `inspect`, `encrypt`, `decrypt`, `verify-all`, `reencrypt`, `encrypt-standalone`, `decrypt-standalone`) for scripting and GUI-less emergency recovery.
- **Vault Key Rotation (Re-encryption)**: `pipeline::reencrypt_vault`, `WorkerCommand::ReencryptVault`, and UI `Re-key` button to re-encrypt an existing `.ffen` vault with fresh random data keys and nonces.
- **Batch Vault Health Verification**: `pipeline::verify_all_vaults`, `WorkerCommand::VerifyAllVaults`, and UI `Verify All` button to validate AEAD tags across all registered vaults without emitting plaintext to disk.
- **Standalone Passphrase Vaults (`.ffenp`)**: Keystore-independent Argon2id + XChaCha20-Poly1305 file encryption (`encrypt_standalone_file` / `decrypt_standalone_file`).
- **Dynamic Argon2id Calibration**: `KdfParams::calibrate()` benchmarks the host CPU during new keystore creation to tune memory/time costs safely above the 64 MiB floor.
- **UI Accessibility & Polish**: Dark/Light theme selector (`ThemeMode`), configurable font scale (`85%`–`140%`), password strength meter, printable offline recovery key HTML sheet export, and shared procedural OS window icon.
- **Cross-Platform CJK Fonts**: Automatic Linux (`NotoSansKR`/`NotoSansJP`/`NotoSansCJK`, `NanumGothic`, `IPA`, `Takao`, `~/.local/share/fonts`) and macOS CJK font discovery.
- **Backwards-Compatibility Fixtures**: Frozen v1 `.ffen` and `.evault` regression tests (`tests/compat_fixtures.rs`).
- **CI, Release & Supply-Chain**: Added macOS CI, Rust 1.89 MSRV check, `cargo-deny` (`deny.toml`), `.github/dependabot.yml`, tag-based release workflow with optional Windows Authenticode signing and `SHA256SUMS.txt`, and `docs/AUDIT_READINESS.md`.

### Fixed
- **In-memory encryption budget accounting**: Failed reservations no longer inflate `inmem_used`, and released Layer 1 buffers properly reclaim budget.
- **Pre-flight disk space checks**: Checks available staging and output filesystem space before starting encryption.
- **Unicode case-collision detection**: Upgraded archive/manifest collision checks from ASCII-only to full Unicode `.to_lowercase()`.

### Changed
- Modularized `src/ui/app.rs`, `src/pipeline.rs`, and `src/worker.rs` into cohesive submodules.
- Clarified multi-layer encryption threat model in READMEs (structural defense-in-depth under a single keystore KEK).

---

## [0.1.0] - 2026-12-03

### Added
- Initial release with 2-layer single-file and 3-layer nested folder AEAD encryption (`AES-256-GCM` + `XChaCha20-Poly1305`), `Argon2id` Envelope KMS (`keystore.ffen.db`), 256-bit Recovery Key with rotation, GUI drag-and-drop, vault preview & partial decryption, Watch Folder auto-encryption, system tray & idle auto-lock, and KO/EN/JA localization.
