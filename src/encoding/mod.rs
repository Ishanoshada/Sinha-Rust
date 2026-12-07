//! Sinhala 6-bit encoding, key formatting, and error-correcting check codes.
//! Mirrors the `sinha.encoding` Python package.

pub mod checks;
pub mod codec;

pub use checks::{check_letters, correct_check, verify_check, with_check, CorrectStatus};
pub use codec::{
    ct_eq, from_letters, generate_key, group, parse_key, to_letters, EncodingError, ALPHABET,
};
