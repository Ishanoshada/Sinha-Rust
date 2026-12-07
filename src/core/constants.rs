//! Core constants for the Sinha permutation, sponge, and utilities.
//! Direct port of `sinha/core/constants.py`.

pub const ROUNDS: usize = 12;
pub const RATE: usize = 16;
pub const TAG_LEN: usize = 16;
pub const M64: u64 = u64::MAX;
