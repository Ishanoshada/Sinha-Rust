//! SinhaRSA: RSA-OAEP hybrid encryption and RSA-PSS signatures over the Sinha sponge.
//!
//! Research prototype. Custom composition, no independent review. Use a
//! vetted library for real secrets.

pub mod bigint_ext;
pub mod constants;
pub mod hybrid;
pub mod keys;
pub mod oaep;
pub mod primes;
pub mod pss;

pub use constants::{SinhaRSAError, HARD_MIN_BITS, MIN_BITS};
pub use hybrid::{decrypt_pk, encrypt_pk};
pub use keys::{
    export_private, export_public, generate_keypair, import_private, import_public, key_fingerprint,
    ExportPrivateOptions, Kdf, PrivateKey, PublicKey,
};
pub use pss::{sign, verify};
