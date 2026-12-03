use thiserror::Error;

/// Single error type for the whole workspace. Crates map platform/store
/// errors into this; callers match on `code()` for IPC/CLI surfaces.
#[derive(Debug, Error)]
pub enum HmcmError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("yaml: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("utf8 path: {0}")]
    Utf8Path(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("unsupported on this platform/volume: {0}")]
    Unsupported(String),

    #[error("journal unhealthy: {0}")]
    JournalUnhealthy(String),

    #[error("store unhealthy: {0}")]
    StoreUnhealthy(String),

    #[error("policy invalid: {0}")]
    PolicyInvalid(String),

    #[error("cancelled")]
    Cancelled,

    #[error("internal: {0}")]
    Internal(String),
}

impl HmcmError {
    /// Stable machine-readable code for IPC/CLI (`HMCMM-xxxx` family).
    pub fn code(&self) -> &'static str {
        match self {
            HmcmError::Io(_) => "HMCMM-5001",
            HmcmError::Json(_) => "HMCMM-5002",
            HmcmError::Yaml(_) => "HMCMM-5003",
            HmcmError::Sqlite(_) => "HMCMM-5004",
            HmcmError::Utf8Path(_) => "HMCMM-4002",
            HmcmError::InvalidInput(_) => "HMCMM-4001",
            HmcmError::NotFound(_) => "HMCMM-4004",
            HmcmError::PermissionDenied(_) => "HMCMM-5005",
            HmcmError::Unsupported(_) => "HMCMM-5006",
            HmcmError::JournalUnhealthy(_) => "HMCMM-5007",
            HmcmError::StoreUnhealthy(_) => "HMCMM-5008",
            HmcmError::PolicyInvalid(_) => "HMCMM-4003",
            HmcmError::Cancelled => "HMCMM-4005",
            HmcmError::Internal(_) => "HMCMM-5000",
        }
    }
}
