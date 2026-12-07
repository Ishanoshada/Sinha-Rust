//! Error hierarchy for Sinhala-JWT (flattened into one enum; Rust has no
//! exception subclassing, but each Python exception class gets a variant so
//! callers can still match on the specific failure kind).
//! Direct port of `sinha/jwt/errors.py`.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// Generic base-class message (`JWTError` raised directly, e.g. claims
    /// not JSON-serializable, or a bad `mode`/`encoding` argument).
    #[error("{0}")]
    Generic(String),
    #[error("{0}")]
    InvalidKey(String),
    #[error("{0}")]
    Decode(String),
    #[error("{0}")]
    UnknownKeyId(String),
    #[error("{0}")]
    UnsupportedAlgorithm(String),
    #[error("{0}")]
    InvalidSignature(String),
    #[error("{0}")]
    Decryption(String),
    #[error("{0}")]
    InvalidClaim(String),
    #[error("{0}")]
    MissingClaim(String),
    #[error("{0}")]
    ExpiredToken(String),
    #[error("{0}")]
    ImmatureToken(String),
    #[error("{0}")]
    InvalidIssuer(String),
    #[error("{0}")]
    InvalidAudience(String),
    #[error("{0}")]
    InvalidSubject(String),
    #[error("{0}")]
    RevokedToken(String),
    #[error("{0}")]
    Replay(String),
}

impl From<super::json::JsonError> for JwtError {
    fn from(e: super::json::JsonError) -> Self {
        JwtError::Generic(format!("claims are not JSON serialisable: {}", e))
    }
}
