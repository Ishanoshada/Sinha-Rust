//! Constants and error type for SinhaRSA (public-key add-on).
//! Direct port of `sinha/rsa/constants.py`.

use thiserror::Error;

// Sponge domains. Existing package domains: 4 key checksum, 5/6/7 KDF, 8 hash, 9 MAC, 10 roll.
pub const D_LABEL: u8 = 11;
pub const D_MASK: u8 = 12;
pub const D_MSG: u8 = 13;
pub const D_PSS: u8 = 14;
pub const D_KEYCHK: u8 = 15;

pub const HLEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const E: u32 = 65537;
pub const MIN_BITS: u32 = 2048;
pub const HARD_MIN_BITS: u32 = 1024;
pub const WIRE: &[u8] = b"SINHA-PK1";

/// Single, uniform error for every decrypt/verify failure (no oracle), plus
/// the assorted `ValueError`s raised by key parsing/generation in Python.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SinhaRSAError {
    #[error("Decryption fail")]
    DecryptionFail,
    #[error("{0}")]
    Value(String),
}

impl SinhaRSAError {
    pub fn value(msg: impl Into<String>) -> Self {
        SinhaRSAError::Value(msg.into())
    }
}
