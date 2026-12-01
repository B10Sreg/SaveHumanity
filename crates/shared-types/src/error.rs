use thiserror::Error;

/// Unified error type across Shield Anti-Dark-Patterns crates.
#[derive(Debug, Error)]
pub enum ShieldError {
    #[error("Invalid URL provided: {0}")]
    InvalidUrl(String),

    #[error("DOM analysis failed: {0}")]
    DomAnalysis(String),

    #[error("ML inference error: {0}")]
    MlInference(String),

    #[error("Security check error: {0}")]
    SecurityCheck(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Cache error: {0}")]
    Cache(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Notification delivery failed: {0}")]
    Notification(String),

    #[error("Audit failed: {0}")]
    Audit(String),
}

pub type ShieldResult<T> = Result<T, ShieldError>;
