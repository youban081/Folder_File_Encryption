# ffen — Folder and File Encryption

[한국어](README.md) | **English** | [日本語](README.ja.md)

[First use](#first-use) · [Build and run](#build-and-run) · [Review and improvement record](docs/README.en.md)

A local desktop app for encrypting files and folders, with Korean, English and Japanese interfaces and a built-in manual. It uses authenticated encryption and an encrypted key catalog. The distribution contains one GUI executable, `ffen`.

## Build and run

- Requires Rust 1.95 or newer and a Windows 10/11, macOS or Linux graphical session.
- Linux build packages: libxcb-render0-dev, libxcb-shape0-dev, libxcb-xfixes0-dev, libxkbcommon-dev libxkbcommon-x11-dev, libssl-dev, pkg-config.
- The Linux tray uses a StatusNotifier host without GTK. The window remains usable if tray initialization fails.

```sh
cargo build --locked --release --bin ffen
cargo run --locked --release --bin ffen
```

The Windows executable is `target/release/ffen.exe` inside the project; other platforms use `target/release/ffen`. Double-click or launch it directly.

## Features

| Feature | Behavior |
|---|---|
| Standard `.ffen` vaults | Files use per-file AES-256-GCM and an AES container; folders add an independent XChaCha20-Poly1305 outer layer |
| Independent `.ffenp` files | Passphrase-based file encryption and restoration without a key catalog |
| Key management | Argon2id, master-password changes, recovery-key rotation and re-encryption with fresh data keys |
| Restore and manage | Full/selective restore, preview, search/sort, relink paths, delete records and full integrity checks |
| Original cleanup | Keep, ask, Trash, permanent deletion or secure wipe; changed originals block deletion |
| Automation | Folder watching after stability checks, with subfolder and existing-file options |
| Protection and backups | Quick/idle lock, cancellation, private recovery sheets, authenticated backup import and 20 automatic generations |

## First use

1. Set a strong, unique master password in the GUI and save the recovery key offline.
2. Choose an output folder and original-cleanup policy, then drag in files or folders.
3. Back up the encrypted catalog and recovery key independently and test a real restoration.

A `.ffen` vault needs its matching `keystore.ffen.db` or backup and the master password/recovery key. A recovery key cannot reconstruct a missing catalog. `.ffenp` needs its passphrase. The former `.evault` extension is unsupported.

Windows defaults to per-user local app data for the catalog and the user's `ffen_vaults` folder for output; the GUI shows the actual paths. Password and recovery-key changes affect the current catalog, so historical backup credentials may remain valid. Re-encrypt to replace exposed data keys.

To import a backup, enter **that backup's master password** on the lock screen first. After authentication, the existing catalog is retained in a unique private `keystore_before_import_…` copy before replacement. Import does not merge keys; retain the old copy until every needed vault is restored.

## Safety and processing

### Formats and verification

- The `.ffen` v1 and `FFENP1` binary formats are retained. File bytes, names, empty folders, modification times and the Unix owner-executable bit are preserved with private restored permissions. ACLs, ownership, xattrs, creation times and hardlink relationships are not fully backed up.
- Before publication, every inner key, AEAD stream, file ID, size and SHA-256 is verified, and the saved catalog is reauthenticated. Verification shares restoration code but does not save file plaintext to disk. Intermediate encrypted containers and manifests may use owner-only temporary storage.
- Actual restoration verifies private staging, then synchronizes the completed output once before publication. Existing destinations are never replaced or merged. Original contents are checked again before deletion.
- Named NTFS streams, nonportable names, Unicode/case collisions, symlinks/junctions and unsupported file types are rejected. Secure wipe refuses multiple hardlinks.
### Resource limits

- Limits are 64 MiB per catalog, 32 MiB per manifest, 1 TiB per logical archive and 128 path components. Capacity/verification failures retain existing keys and originals. Use another catalog when one fills up.
- The default KDF budget is 256 MiB, six iterations and four lanes, with serialized derivation. Older custom files above it need separate recovery with their original trusted tool.
### Lock, watching and deletion

- Lock hides the UI immediately and requests cooperative cancellation. KDF calls, filesystem calls and wiping may not stop immediately. Zeroizing app buffers cannot guarantee erasure of OS/library copies, paging or dumps.
- Watch overload stops watching and retains originals. Reduce activity and restart with existing-file processing enabled. Reserved watch_extra_dirs/watch_ignore_patterns/watch_ignore_hidden settings are not active filters.
- Random/zero overwrite cannot guarantee physical erasure on SSDs, snapshots or backups. Normal errors/cancellation clean up temporary files; abandoned marked workspaces are cleaned when their root is next used.

## Development and release

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo check --locked --no-default-features --lib
cargo deny check advisories bans licenses sources
cargo run --locked --bin ffen -- --smoke-test
```

Unit, integration and mutation tests and synthetic fixtures are included in the repository and run in CI. See the [review and improvement record](docs/README.en.md) for findings, fixes, benchmark methods and unverified areas. Smoke testing opens and closes the real window with isolated storage.

The public password for synthetic compatibility fixtures is documented in `tests/fixtures/README.md`. Never use it for real data.

`src`, `vendor` and Cargo files are build sources; `.github` and `scripts` support GitHub checks and releases. Releases run CI first and package one GUI, SHA-256 checksums and original dependency/font notices. Optional Windows signing uses WINDOWS_SIGN_CERT_BASE64/WINDOWS_SIGN_CERT_PASSWORD; macOS signing uses MACOS_SIGN_CERT_BASE64/MACOS_SIGN_CERT_PASSWORD/MACOS_SIGN_IDENTITY; notarization uses MACOS_NOTARY_KEY_BASE64/MACOS_NOTARY_KEY_ID/MACOS_NOTARY_ISSUER. Builds without credentials are unsigned.

The app is MIT licensed. Linux tray ksni 0.3.8 contains a zbus 6 compatibility patch and retains Unlicense. Preserve original dependency/font notices including OFL-1.1 and Ubuntu-font-1.0 when redistributing. Report vulnerabilities privately through this repository's GitHub Security Advisories.
