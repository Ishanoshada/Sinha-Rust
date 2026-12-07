//! Cryptographic sponge hash, MAC, fingerprint, and rolling hash utilities.
//! Mirrors the `sinha.hashing` Python package.

pub mod rolling;
pub mod sponge_hash;

pub use rolling::{RollInput, SinhaRoll, DOM_ROLL, P61};
pub use sponge_hash::{fingerprint, mac_verify, sinha_hash, sinha_mac, SinhaHash, DOM_HASH, DOM_MAC, HASH_LETTERS};
