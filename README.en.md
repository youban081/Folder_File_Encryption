# ffen — Folder & File Encryption

> Requires Rust 1.89 or newer. Decryption refuses an existing destination file or folder; it never overwrites or merges it. Choose another output directory or move the existing item first.
>
> Saves and backups are refused if another instance changed the keystore. Lock and unlock again to reload it. Original deletion rechecks file contents and vault integrity, which adds verification time for large files.

[한국어](README.md) | **English** | [日本語](README.ja.md)

A Rust desktop security vault application that protects local files and folders with multi-layer AEAD (Authenticated Encryption with Associated Data) encryption, automatic key management (KMS), and full integrity verification.

---

## Cryptographic Architecture

`ffen` automatically selects multi-layer encryption depending on the target (single file vs. folder) and outputs a single `.ffen` vault file. (Decryption of legacy `.evault` vaults is also supported.)

### 1. Single File — 2-Layer Encryption

```text
Original File
  └─[Layer 1: AES-256-GCM]─▶ <UUID>.enc (unique random per-file key)
      └─[Layer 2: AES-256-GCM]─▶ Encrypted folder container
          └─▶ <name>.ffen
```

### 2. Folder — 3-Layer Nested Encryption

```text
All Files in Folder
  └─[Layer 1: rayon-parallel AES-256-GCM]─▶ Per-file unique random keys (<UUID>.enc)
      └─[Layer 2: AES-256-GCM]─▶ Encrypted TAR archive + manifest container
          └─[Layer 3: XChaCha20-Poly1305]─▶ Outermost wrapper encryption
              └─▶ <name>.ffen
```

### 3. Envelope KMS, Layering Model & Memory Security

- **Master Key Derivation & Calibration**: Derives the master key-encryption key (KEK) from your master password using `Argon2id`, automatically calibrating parameters for the host CPU on new keystore setup (never below the 64 MiB floor).
- **Encrypted Local Keystore & Layering Scope**: All per-file, container, and outer wrapper data keys (DEKs) are stored encrypted inside `keystore.ffen.db`. Because every layer's DEK is protected under the same keystore and master KEK, 2-layer / 3-layer nesting provides **structural defense-in-depth** (cipher diversity across `AES-256-GCM` + `XChaCha20-Poly1305`, filename/tree metadata hiding, and per-file key isolation) rather than independent separate-key security boundaries.
- **256-bit Recovery Key, Rotation & Printable Sheet**: Generates a one-time 256-bit Recovery Key on initial setup with printable offline HTML sheet export, and supports rotating to a brand-new Recovery Key anytime in **Settings / Security**.
- **Automatic Memory Zeroization (`zeroize`)**: All in-memory key material is immediately zeroed out on manual lock, idle auto-lock, app exit, and `Drop`.

---

## Key Features

- **Multi-Language UI (Korean / English / Japanese)**: Switch languages live anytime from the dedicated **Language** tab or the top-right selector on the lock screen. Updates the OS window title, built-in user manual, and dynamically prioritizes native CJK system fonts for clean baseline alignment.
- **GUI Drag & Drop**: Drop files or folders onto the window to encrypt immediately, or drop `.ffen` vaults to auto-decrypt.
- **Post-Encryption Original Handling & 2-Step Delete Prompt**: Choose between **Ask every time**, **Move to Recycle Bin**, **Delete permanently**, or **Secure wipe (random + zero overwrite)**. In *Ask every time* mode, a 2-step confirmation dialog appears only after 100% AEAD + SHA-256 verification succeeds (`Esc` supported).
- **Vault Preview & Partial Decryption**: Inspect the file list and sizes inside any `.ffen` vault without decrypting the whole archive, and selectively decrypt only the files you check.
- **Vault List Management, Batch Verify & Key Rotation**: Real-time search, full/partial decryption, **Verify All** batch AEAD health check, **Re-key** (re-encrypt with fresh random data keys), **Relink** for moved `.ffen` files, and record/file deletion.
- **Headless CLI (`ffen-cli`) & Standalone Passphrase Vaults (`.ffenp`)**: Includes `ffen-cli` for terminal/scripted recovery and a keystore-independent `.ffenp` format protected directly by a passphrase.
- **Theme (Dark/Light), Font Scale & Password Strength Meter**: Live Dark/Light theme and accessibility font scale (`85%`–`140%`) in Settings, plus real-time password strength feedback.
- **Watch Folder Auto-Encryption**: Real-time background encryption with configurable original handling (Keep / Recycle Bin / Permanent / Secure Wipe), **recursive subfolder watching**, and **encrypt existing files on start**.
- **Manual & Automatic Keystore Backup**: Export/import backups manually, or set an **Auto-Backup Folder** so `keystore_auto_backup.ffen.db` updates automatically after every vault or credential change.
- **System Tray & Idle Auto-Lock**: Optional minimize-to-tray on close, Quick Lock from tray menu, configurable idle auto-lock (5 / 15 / 30 min / Disabled), and cooperative cancellation for large jobs.
- **Persistent Settings (`config.json`) & Built-in User Manual**: Atomically persists all user preferences and includes a built-in localized manual tab.

---

## Project Structure

```text
folder_file_encryption/
├── .github/workflows/ci.yml  # Windows & Linux build/test CI
├── Cargo.toml                # Package metadata and dependencies
├── Cargo.lock                # Dependency lockfile
├── SECURITY.md               # Security policy, threat model, and limitations
├── README.md                 # Korean documentation
├── README.en.md              # English documentation
├── README.ja.md              # Japanese documentation
├── docs/
│   └── FORMAT.md             # .ffen binary stream & Keystore format specification (v1)
├── tests/
│   └── fuzz_parsers.rs       # Header, AEAD stream, Keystore, and vault parser fuzz tests
└── src/
    ├── main.rs               # Application entry point (eframe/egui)
    ├── lib.rs                # Library module exports
    ├── crypto.rs             # AES-256-GCM, XChaCha20-Poly1305, Argon2id, SHA-256
    ├── keystore.rs           # Envelope KMS, keystore.ffen.db, recovery key rotation, zeroize
    ├── pipeline.rs           # 2/3-layer encrypt/decrypt, vault preview, partial decrypt, secure wipe
    ├── secure_fs.rs          # Owner-only staging, link/reparse rejection, atomic publication
    ├── worker.rs             # Background worker thread, Watch Folder, auto-backup, cancellation
    ├── config.rs             # Persistent settings (config.json) and language/delete policy types
    ├── error.rs              # Unified error type (FfenError)
    └── ui/
        ├── mod.rs            # UI module wiring
        ├── app/
        │   ├── mod.rs        # FfenApp state, header/tabs/logs, eframe::App & shared UI helpers
        │   ├── events.rs     # Worker/tray event polling, idle auto-lock, drag-and-drop
        │   ├── workspace.rs  # Main workspace, drop zone, encryption controls, Watch Folder panel
        │   ├── vault_list.rs # Vault list, real-time search, decrypt/preview/relink/delete actions
        │   ├── settings.rs   # Settings / Security tab and Language tab
        │   └── modals.rs     # 2-step original delete, vault delete, and vault preview modals
        ├── auth.rs           # First-run setup, unlock, and recovery key reset screens
        ├── fonts.rs          # Cross-platform (Windows/Linux/macOS) language-aware CJK font loader
        ├── i18n.rs           # Korean / English / Japanese localization helpers & window title
        ├── manual.rs         # Built-in multi-language User Manual tab
        └── tray.rs           # System tray icon and menu integration
```

---

## Requirements, Build, Run & Test

### Requirements

- **OS**: Windows 10 / 11 (primary target; Linux build & test verified via CI)
- **Rust Toolchain**: Rust 1.89 or newer (`edition 2021`, `rustup`, `cargo`)
- **CJK Fonts**: Automatically loads Windows (`malgun.ttf`, `meiryo.ttc`, `YuGothM.ttc`, etc.) and Linux (`NotoSansKR`/`NotoSansJP`/`NotoSansCJK`, `NanumGothic`, `ipagp.ttf`, `TakaoPGothic.ttf`, plus `~/.local/share/fonts`) system fonts and adjusts font priority dynamically based on the active language.

### Commands

```powershell
# Build optimized release binary
cargo build --release

# Run in release mode
cargo run --release

# Run all unit & integration tests
cargo test --all-targets
```

---

## Quick Start Guide

> Paths below are examples; `<username>` represents your Windows user account name.

### 1. First Launch & Keystore Setup

1. On first launch, choose a master password (8+ characters) to initialize your encrypted Keystore.
   - Default Keystore path: `C:\Users\<username>\AppData\Local\ffen\keystore.ffen.db`
2. Back up the one-time **256-bit Recovery Key** displayed right after creation in a safe offline location or password manager.

### 2. Encrypting Files & Folders

1. **Drag & drop** files or folders onto the window, or click **Encrypt Files** / **Encrypt Folder**.
2. Resulting `.ffen` vaults are saved to the output folder (default: `C:\Users\<username>\ffen_vaults`).
3. With **Ask every time** selected, a 2-step prompt asks whether to delete the original and how (**Move to Recycle Bin / Delete Permanently / Secure Wipe**) once integrity verification passes.

### 3. Decryption, Preview & Vault Management

1. Drop a `.ffen` file onto the window or click **Decrypt** in the Vault List to restore plaintext.
2. Click **Preview** on any vault to inspect its contents and decrypt only the files you select.
3. Click **Delete** to remove only the Keystore entry or also delete the `.ffen` file (Recycle Bin or permanent).

### 4. Watch Folder Auto-Encryption

1. In the **Watch Folder** panel, choose a folder, configure the original-file policy, optional **Watch subfolders recursively**, and **Encrypt existing files on start**, then click **Start Watch**.

---

## Security Notes & Troubleshooting

- **Always Back Up Your Keystore & Recovery Key (Cross-Machine Recovery)**: `.ffen` files cannot be decrypted if `keystore.ffen.db` is lost. Recovering on another machine requires your **`keystore.ffen.db` backup**, your **master password or 256-bit Recovery Key**, and the **`.ffen` vault files**. Export periodic backups or configure an **Auto-Backup Folder** in **Settings / Security**.
- **Password Change & Recovery Key Rotation Limits**: Rotating your password or recovery key invalidates the old credential only in the **latest `keystore.ffen.db`** — it cannot retroactively revoke credentials stored inside previously exported backups. If a data key itself is compromised, re-encrypt the affected data under fresh keys.
- **Secure Wipe Note**: Secure wipe overwrites files (1 random pass + 1 zero pass + `sync_all`) and never silently falls back to plain deletion on overwrite failure. However, SSD wear-leveling/TRIM, journaling/CoW filesystems, OS snapshots, and backups mean physical erasure cannot be guaranteed.
- **Integrity Verification & Change Detection**: Originals are deleted only after AEAD + SHA-256 verification, durable Keystore persistence, atomic vault publishing, and a pre-delete snapshot check confirming the source did not change during encryption.
- **Security Policy & Format Spec**: See [SECURITY.md](SECURITY.md) for the threat model and vulnerability disclosure policy, and [docs/FORMAT.md](docs/FORMAT.md) for the `.ffen` and Keystore format specification. (No independent third-party security audit has been completed.)
- **Windows Defender "Controlled Folder Access"**:
  - If Controlled Folder Access (Ransomware Protection) is enabled, writing to protected folders (`Documents`, `Desktop`, `Pictures`) may be blocked.
  - Use a regular directory such as the default `C:\Users\<username>\ffen_vaults`, or allow `ffen.exe` in **Windows Security → Virus & threat protection → Ransomware protection → Allow an app through Controlled folder access**.
