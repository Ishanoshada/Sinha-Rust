//! Memory-hard key derivation (ROMix) over the Sinha permutation.
//! Direct port of `sinha/kdf/romix.py`.

use crate::core::{perm, xof};
use std::time::Instant;

pub const MIN_LOGN: u32 = 20;
pub const MAX_LOGN: u32 = 22;
pub const MAX_PASSES: u32 = 8;

/// Derive a 32-byte key from `password` and `salt` using ROMix.
pub fn derive_key(password: &[u8], salt: &[u8], logn: u32, passes: u32) -> Vec<u8> {
    let n: usize = 1usize << logn;
    let mut input = Vec::with_capacity(4 + password.len() + salt.len() + 2);
    input.extend_from_slice(&(password.len() as u32).to_be_bytes());
    input.extend_from_slice(password);
    input.extend_from_slice(salt);
    input.push(logn as u8);
    input.push(passes as u8);
    let seed = xof(&input, 64, 5);

    let mut columns = [0u64; 8];
    for i in 0..8 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&seed[i * 8..i * 8 + 8]);
        columns[i] = u64::from_le_bytes(buf);
    }

    for _ in 0..passes {
        let mut memory: Vec<[u64; 8]> = Vec::with_capacity(n);
        for _ in 0..n {
            memory.push(columns);
            columns = perm(columns);
        }
        for _ in 0..n {
            let block = memory[(columns[0] as usize) & (n - 1)];
            let mut mixed = [0u64; 8];
            for i in 0..8 {
                mixed[i] = columns[i] ^ block[i];
            }
            columns = perm(mixed);
        }
    }

    let mut tail = Vec::with_capacity(64 + salt.len());
    for c in columns.iter() {
        tail.extend_from_slice(&c.to_le_bytes());
    }
    tail.extend_from_slice(salt);
    xof(&tail, 32, 6)
}

/// Choose a KDF cost near the requested runtime for this machine.
pub fn calibrate(seconds: f64) -> (u32, u32) {
    let mut state = [1u64, 2, 3, 4, 5, 6, 7, 8];
    let started = Instant::now();
    for _ in 0..1000 {
        state = perm(state);
    }
    let elapsed = started.elapsed().as_secs_f64().max(1e-9);
    let rate = 1000.0 / elapsed;
    let budget = (2.0f64).max(seconds * rate) as u64;
    let budget = budget.max(2);
    let logn_f = ((budget as f64 / 2.0).log2()).floor() as i64;
    let logn = (logn_f.clamp(MIN_LOGN as i64, MAX_LOGN as i64)) as u32;
    let passes_f = (budget as f64 / (2.0 * (1u64 << logn) as f64)).round() as i64;
    let passes = passes_f.clamp(1, MAX_PASSES as i64) as u32;
    (logn, passes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_deterministic_and_sensitive() {
        let salt = b"salt123456789012";
        let k1 = derive_key(b"pw", salt, 10, 1);
        assert_eq!(k1.len(), 32);
        assert_eq!(k1, derive_key(b"pw", salt, 10, 1));
        assert_ne!(k1, derive_key(b"pw", b"salt123456789013", 10, 1));
        assert_ne!(k1, derive_key(b"pw", salt, 10, 2));
    }

    #[test]
    fn calibrate_within_bounds() {
        let (logn, passes) = calibrate(0.05);
        assert!(logn >= MIN_LOGN && logn <= MAX_LOGN);
        assert!(passes >= 1 && passes <= MAX_PASSES);
    }
}
