//! Core mathematical primitives, permutation, and sponge XOF.
//! Mirrors the `sinha.core` Python package.

pub mod constants;
pub mod gf;
pub mod permutation;
pub mod sponge;
pub mod text;

pub use constants::{M64, RATE, ROUNDS, TAG_LEN};
pub use gf::{ginv, gmul};
pub use permutation::{mds, p, perm, perm_reference, round_constants, sbox, t_tables, xor_into};
pub use sponge::xof;
pub use text::AsSinhaBytes;
