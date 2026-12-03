use thiserror::Error;

/// Unified error type for the `ffen` crate.
#[derive(Debug, Error)]
pub enum FfenError {
    #[error("I/O error: {0}")]
    Io(#[source] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Cryptography error: {0}")]
    Crypto(String),

    #[error("Key derivation error: {0}")]
    Kdf(String),

    #[error("Keystore error: {0}")]
    Keystore(String),

    #[error("Keystore is locked")]
    KeystoreLocked,

    #[error("Invalid password or authentication failed")]
    AuthenticationFailed,

    #[error("Key not found: {0}")]
    KeyNotFound(String),

    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("Integrity verification failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("Archive/container error: {0}")]
    Archive(String),

    #[error("File walk error: {0}")]
    WalkDir(#[from] walkdir::Error),

    #[error("File watcher error: {0}")]
    Watcher(#[from] notify::Error),

    #[error("Channel communication error: {0}")]
    Channel(String),

    #[error("Invalid path: {0}")]
    InvalidPath(String),

    #[error("Operation cancelled")]
    Cancelled,

    #[error("UI error: {0}")]
    Ui(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, FfenError>;

#[derive(Debug, thiserror::Error)]
#[error("Operation cancelled")]
pub(crate) struct OperationCancelled;

impl From<std::io::Error> for FfenError {
    fn from(error: std::io::Error) -> Self {
        if error
            .get_ref()
            .is_some_and(|e| e.is::<OperationCancelled>())
        {
            Self::Cancelled
        } else {
            Self::Io(error)
        }
    }
}
