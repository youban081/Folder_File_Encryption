//! Persistent application settings stored as JSON.

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{FfenError, Result};

/// UI display language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    Korean,
    English,
    Japanese,
}

impl Language {
    pub const ALL: [Self; 3] = [Self::Korean, Self::English, Self::Japanese];

    /// Native display name of the language (always shown in its own script).
    pub fn native_name(self) -> &'static str {
        match self {
            Self::Korean => "한국어",
            Self::English => "English",
            Self::Japanese => "日本語",
        }
    }

    /// Short ISO-639-1 language code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Korean => "KO",
            Self::English => "EN",
            Self::Japanese => "JA",
        }
    }
}

/// Inactivity timeout before automatically locking the keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AutoLockTimeout {
    FiveMinutes,
    #[default]
    FifteenMinutes,
    ThirtyMinutes,
    Disabled,
}

impl AutoLockTimeout {
    /// All supported timeout options in display order.
    pub const ALL: [Self; 4] = [
        Self::FiveMinutes,
        Self::FifteenMinutes,
        Self::ThirtyMinutes,
        Self::Disabled,
    ];

    /// Localized display label for UI selectors (Korean default).
    pub fn label(self) -> &'static str {
        self.label_in(Language::Korean)
    }

    /// Localized display label in `lang`.
    pub fn label_in(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::Korean, Self::FiveMinutes) => "5분",
            (Language::Korean, Self::FifteenMinutes) => "15분",
            (Language::Korean, Self::ThirtyMinutes) => "30분",
            (Language::Korean, Self::Disabled) => "사용 안 함",
            (Language::English, Self::FiveMinutes) => "5 min",
            (Language::English, Self::FifteenMinutes) => "15 min",
            (Language::English, Self::ThirtyMinutes) => "30 min",
            (Language::English, Self::Disabled) => "Disabled",
            (Language::Japanese, Self::FiveMinutes) => "5分",
            (Language::Japanese, Self::FifteenMinutes) => "15分",
            (Language::Japanese, Self::ThirtyMinutes) => "30分",
            (Language::Japanese, Self::Disabled) => "無効",
        }
    }

    /// Timeout duration, or `None` when auto-lock is disabled.
    pub fn duration(self) -> Option<Duration> {
        match self {
            Self::FiveMinutes => Some(Duration::from_secs(5 * 60)),
            Self::FifteenMinutes => Some(Duration::from_secs(15 * 60)),
            Self::ThirtyMinutes => Some(Duration::from_secs(30 * 60)),
            Self::Disabled => None,
        }
    }
}

/// How an original plaintext file or directory should be deleted after encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OriginalDeleteMode {
    /// Move the original file or directory to the OS Recycle Bin / Trash.
    Trash,
    /// Permanently remove the original file or directory from disk.
    Permanent,
    /// Overwrite regular file contents with random and zero passes before permanent removal.
    SecureWipe,
}

impl OriginalDeleteMode {
    /// Localized display label for UI selectors and logs (Korean default).
    pub fn label(self) -> &'static str {
        self.label_in(Language::Korean)
    }

    /// Localized display label in `lang`.
    pub fn label_in(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::Korean, Self::Trash) => "휴지통으로 이동",
            (Language::Korean, Self::Permanent) => "완전히 삭제",
            (Language::Korean, Self::SecureWipe) => "보안 삭제 (덮어쓰기)",
            (Language::English, Self::Trash) => "Move to Recycle Bin",
            (Language::English, Self::Permanent) => "Delete Permanently",
            (Language::English, Self::SecureWipe) => "Secure Wipe (Overwrite)",
            (Language::Japanese, Self::Trash) => "ゴミ箱へ移動",
            (Language::Japanese, Self::Permanent) => "完全に削除",
            (Language::Japanese, Self::SecureWipe) => "完全消去 (上書き)",
        }
    }
}

/// Post-encryption original deletion policy for manual encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OriginalDeletePolicy {
    #[default]
    Ask,
    Trash,
    Permanent,
    SecureWipe,
}

impl OriginalDeletePolicy {
    pub const ALL: [Self; 4] = [Self::Ask, Self::Trash, Self::Permanent, Self::SecureWipe];

    pub fn label(self) -> &'static str {
        self.label_in(Language::Korean)
    }

    pub fn label_in(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::Korean, Self::Ask) => "매번 물어보기",
            (Language::Korean, Self::Trash) => "검증 후 휴지통으로 이동",
            (Language::Korean, Self::Permanent) => "검증 후 완전히 삭제",
            (Language::Korean, Self::SecureWipe) => "검증 후 보안 삭제 (덮어쓰기)",
            (Language::English, Self::Ask) => "Ask every time",
            (Language::English, Self::Trash) => "Move to Recycle Bin after verify",
            (Language::English, Self::Permanent) => "Delete permanently after verify",
            (Language::English, Self::SecureWipe) => "Secure wipe after verify",
            (Language::Japanese, Self::Ask) => "毎回確認する",
            (Language::Japanese, Self::Trash) => "検証後にゴミ箱へ移動",
            (Language::Japanese, Self::Permanent) => "検証後に完全に削除",
            (Language::Japanese, Self::SecureWipe) => "検証後に完全消去 (上書き)",
        }
    }

    pub fn auto_mode(self) -> Option<OriginalDeleteMode> {
        match self {
            Self::Ask => None,
            Self::Trash => Some(OriginalDeleteMode::Trash),
            Self::Permanent => Some(OriginalDeleteMode::Permanent),
            Self::SecureWipe => Some(OriginalDeleteMode::SecureWipe),
        }
    }
}

/// Post-encryption original deletion policy for Watch Folder auto-encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WatchDeletePolicy {
    #[default]
    Keep,
    Trash,
    Permanent,
    SecureWipe,
}

impl WatchDeletePolicy {
    pub const ALL: [Self; 4] = [Self::Keep, Self::Trash, Self::Permanent, Self::SecureWipe];

    pub fn label(self) -> &'static str {
        self.label_in(Language::Korean)
    }

    pub fn label_in(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::Korean, Self::Keep) => "원본 보존",
            (Language::Korean, Self::Trash) => "휴지통으로 이동",
            (Language::Korean, Self::Permanent) => "완전히 삭제",
            (Language::Korean, Self::SecureWipe) => "보안 삭제 (덮어쓰기)",
            (Language::English, Self::Keep) => "Keep original",
            (Language::English, Self::Trash) => "Move to Recycle Bin",
            (Language::English, Self::Permanent) => "Delete permanently",
            (Language::English, Self::SecureWipe) => "Secure wipe (overwrite)",
            (Language::Japanese, Self::Keep) => "元のファイルを保持",
            (Language::Japanese, Self::Trash) => "ゴミ箱へ移動",
            (Language::Japanese, Self::Permanent) => "完全に削除",
            (Language::Japanese, Self::SecureWipe) => "完全消去 (上書き)",
        }
    }

    pub fn delete_mode(self) -> Option<OriginalDeleteMode> {
        match self {
            Self::Keep => None,
            Self::Trash => Some(OriginalDeleteMode::Trash),
            Self::Permanent => Some(OriginalDeleteMode::Permanent),
            Self::SecureWipe => Some(OriginalDeleteMode::SecureWipe),
        }
    }
}

/// UI color theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub const ALL: [Self; 2] = [Self::Dark, Self::Light];

    pub fn label_in(self, lang: Language) -> &'static str {
        match (lang, self) {
            (Language::Korean, Self::Dark) => "다크 테마",
            (Language::Korean, Self::Light) => "라이트 테마",
            (Language::English, Self::Dark) => "Dark theme",
            (Language::English, Self::Light) => "Light theme",
            (Language::Japanese, Self::Dark) => "ダークテーマ",
            (Language::Japanese, Self::Light) => "ライトテーマ",
        }
    }
}

fn default_font_scale_pct() -> u16 {
    100
}

fn default_true() -> bool {
    true
}

/// Persistent user-configurable application settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    pub language: Language,
    pub theme: ThemeMode,
    #[serde(default = "default_font_scale_pct")]
    pub font_scale_pct: u16,
    pub output_dir: Option<PathBuf>,
    pub watch_dir: Option<PathBuf>,
    #[serde(default)]
    /// Reserved compatibility field; currently only `watch_dir` is watched.
    pub watch_extra_dirs: Vec<PathBuf>,
    #[serde(default)]
    /// Reserved compatibility field; not an active exclusion policy.
    pub watch_ignore_patterns: Vec<String>,
    #[serde(default = "default_true")]
    /// Reserved compatibility field, retained when saving existing configurations.
    pub watch_ignore_hidden: bool,
    #[serde(default)]
    pub compress_vaults: bool,
    pub delete_original: bool,
    pub delete_policy: OriginalDeletePolicy,
    pub watch_delete_original: bool,
    pub watch_delete_policy: WatchDeletePolicy,
    pub watch_recursive: bool,
    pub watch_encrypt_existing: bool,
    pub auto_backup_dir: Option<PathBuf>,
    pub auto_lock: AutoLockTimeout,
    pub minimize_to_tray_on_close: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: Language::default(),
            theme: ThemeMode::default(),
            font_scale_pct: default_font_scale_pct(),
            output_dir: None,
            watch_dir: None,
            watch_extra_dirs: Vec::new(),
            watch_ignore_patterns: Vec::new(),
            watch_ignore_hidden: true,
            compress_vaults: false,
            delete_original: false,
            delete_policy: OriginalDeletePolicy::default(),
            watch_delete_original: false,
            watch_delete_policy: WatchDeletePolicy::default(),
            watch_recursive: false,
            watch_encrypt_existing: false,
            auto_backup_dir: None,
            auto_lock: AutoLockTimeout::default(),
            minimize_to_tray_on_close: false,
        }
    }
}

impl AppConfig {
    /// Returns the clamped font scale factor (`0.85..=1.40`) for UI rendering.
    pub fn effective_font_scale(&self) -> f32 {
        (self.font_scale_pct.clamp(85, 140) as f32) / 100.0
    }
    /// Migrates legacy `delete_original: true` into `OriginalDeletePolicy::Permanent` when
    /// `delete_policy` is still at its default (`Ask`).
    pub fn effective_delete_policy(&self) -> OriginalDeletePolicy {
        if self.delete_policy == OriginalDeletePolicy::Ask && self.delete_original {
            OriginalDeletePolicy::Permanent
        } else {
            self.delete_policy
        }
    }

    /// Migrates legacy `watch_delete_original: true` into `WatchDeletePolicy::Permanent` when
    /// `watch_delete_policy` is still at its default (`Keep`).
    pub fn effective_watch_delete_policy(&self) -> WatchDeletePolicy {
        if self.watch_delete_policy == WatchDeletePolicy::Keep && self.watch_delete_original {
            WatchDeletePolicy::Permanent
        } else {
            self.watch_delete_policy
        }
    }
    /// Returns the default platform-appropriate path for `config.json`.
    pub fn default_path() -> PathBuf {
        if let Some(proj_dirs) = ProjectDirs::from("com", "ffen", "ffen") {
            proj_dirs.config_dir().join("config.json")
        } else {
            PathBuf::from("./ffen_config.json")
        }
    }

    /// Loads configuration from `path`.
    ///
    /// If the file exists but contains invalid JSON, preserves a `.corrupt` backup copy
    /// alongside `path` before falling back to `Self::default()` so subsequent `save()`
    /// calls do not silently destroy user settings.
    pub fn load(path: &Path) -> Self {
        let Ok(contents) = fs::read_to_string(path) else {
            return Self::default();
        };
        match serde_json::from_str(&contents) {
            Ok(cfg) => cfg,
            Err(_) => {
                let mut backup = path.as_os_str().to_os_string();
                backup.push(".corrupt");
                let backup_path = PathBuf::from(backup);
                if !backup_path.exists() {
                    let _ = fs::copy(path, &backup_path);
                }
                Self::default()
            }
        }
    }

    /// Persists configuration to `path` atomically via a temporary file and rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        atomic_write(path, &bytes)
    }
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
            .unwrap_or("config"),
        Uuid::new_v4()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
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

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ffen_{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn roundtrip_save_and_load() {
        let tmp = TempDirGuard::new("config_roundtrip");
        let config_path = tmp.path().join("nested").join("config.json");

        let cfg = AppConfig {
            language: Language::Japanese,
            theme: ThemeMode::Light,
            font_scale_pct: 115,
            output_dir: Some(PathBuf::from("/tmp/output")),
            watch_dir: Some(PathBuf::from("/tmp/watch")),
            watch_extra_dirs: vec![PathBuf::from("/tmp/watch2")],
            watch_ignore_patterns: vec!["*.bak".to_string(), "node_modules".to_string()],
            watch_ignore_hidden: false,
            compress_vaults: true,
            delete_original: true,
            delete_policy: OriginalDeletePolicy::Trash,
            watch_delete_original: true,
            watch_delete_policy: WatchDeletePolicy::SecureWipe,
            watch_recursive: true,
            watch_encrypt_existing: true,
            auto_backup_dir: Some(PathBuf::from("/tmp/backup")),
            auto_lock: AutoLockTimeout::ThirtyMinutes,
            minimize_to_tray_on_close: true,
        };

        cfg.save(&config_path).expect("save config");
        assert!(config_path.exists());

        let loaded = AppConfig::load(&config_path);
        assert_eq!(loaded, cfg);

        // Overwrite existing file atomically and verify updated contents.
        let updated = AppConfig {
            output_dir: None,
            auto_lock: AutoLockTimeout::Disabled,
            ..cfg
        };
        updated.save(&config_path).expect("overwrite config");
        let reloaded = AppConfig::load(&config_path);
        assert_eq!(reloaded, updated);
    }

    #[test]
    fn missing_file_returns_default() {
        let tmp = TempDirGuard::new("config_missing");
        let missing_path = tmp.path().join("does_not_exist.json");

        let loaded = AppConfig::load(&missing_path);
        assert_eq!(loaded, AppConfig::default());
        assert_eq!(loaded.output_dir, None);
        assert_eq!(loaded.watch_dir, None);
        assert!(!loaded.delete_original);
        assert!(!loaded.watch_delete_original);
        assert_eq!(loaded.auto_lock, AutoLockTimeout::FifteenMinutes);
        assert!(!loaded.minimize_to_tray_on_close);
    }

    #[test]
    fn corrupted_json_falls_back_to_default() {
        let tmp = TempDirGuard::new("config_corrupt");
        let corrupt_path = tmp.path().join("config.json");

        fs::write(&corrupt_path, "{ not valid json !!!").expect("write corrupt json");
        let loaded = AppConfig::load(&corrupt_path);
        assert_eq!(loaded, AppConfig::default());

        // Wrong field type should also gracefully fall back without panicking.
        fs::write(&corrupt_path, r#"{"auto_lock": 12345}"#).expect("write wrong type json");
        let loaded_wrong_type = AppConfig::load(&corrupt_path);
        assert_eq!(loaded_wrong_type, AppConfig::default());
    }

    #[test]
    fn partial_json_uses_field_defaults() {
        let tmp = TempDirGuard::new("config_partial");
        let partial_path = tmp.path().join("config.json");

        fs::write(&partial_path, r#"{"delete_original": true}"#).expect("write partial json");
        let loaded = AppConfig::load(&partial_path);
        assert_eq!(
            loaded,
            AppConfig {
                delete_original: true,
                ..AppConfig::default()
            }
        );
    }

    #[test]
    fn auto_lock_timeout_helpers() {
        assert_eq!(AutoLockTimeout::default(), AutoLockTimeout::FifteenMinutes);
        assert_eq!(AutoLockTimeout::ALL.len(), 4);
        assert_eq!(AutoLockTimeout::FiveMinutes.label(), "5분");
        assert_eq!(AutoLockTimeout::FifteenMinutes.label(), "15분");
        assert_eq!(AutoLockTimeout::ThirtyMinutes.label(), "30분");
        assert_eq!(AutoLockTimeout::Disabled.label(), "사용 안 함");

        assert_eq!(
            AutoLockTimeout::FiveMinutes.duration(),
            Some(Duration::from_secs(300))
        );
        assert_eq!(
            AutoLockTimeout::FifteenMinutes.duration(),
            Some(Duration::from_secs(900))
        );
        assert_eq!(
            AutoLockTimeout::ThirtyMinutes.duration(),
            Some(Duration::from_secs(1800))
        );
        assert_eq!(AutoLockTimeout::Disabled.duration(), None);
    }
}
