//! Sinha v1.2.0 experimental cryptographic toolkit (Rust port).
//!
//! This is a line-for-line port of the `Sinha` Python package: a custom
//! 512-bit wide-trail permutation, a sponge hash/MAC/XOF, a Sinhala-letter
//! encoding, a memory-hard KDF, an authenticated cipher, RSA-OAEP/PSS, and a
//! JSON Web Token implementation (Sinhala-JWT).
//!
//! Research prototype. Custom cryptographic composition, no independent
//! review. Use a standard, vetted library for real secrets.

pub mod core;
pub mod encoding;
pub mod hashing;
pub mod kdf;
pub mod cipher;
pub mod rsa;
pub mod jwt;

pub const VERSION: &str = "1.2.0";
