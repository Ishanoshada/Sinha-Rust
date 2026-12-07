//! SinhaPerm 512-bit wide-trail SPN: S-box, Cauchy MDS matrix, and T-tables.
//! Direct port of `sinha/core/permutation.py`.

use super::constants::ROUNDS;
use super::gf::{exp_at, ginv, gmul};
use std::sync::OnceLock;

const BASE: u8 = 0xCB;
const C: u8 = 0x9D;

fn rotl8(v: u8, k: u32) -> u8 {
    v.rotate_left(k)
}

fn bit_parity(v: u8) -> u8 {
    v.count_ones() as u8 & 1
}

struct Tables {
    sbox: [u8; 256],
    mds: [[u8; 8]; 8],
    t: [[u64; 256]; 8],
    rc: Vec<[u64; 8]>,
}

fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    for x in 0..256usize {
        let mut acc: u8 = 0;
        for i in 0..8u32 {
            let bit = bit_parity(rotl8(BASE, i) & ginv(x as u8));
            acc ^= bit << i;
        }
        sbox[x] = acc ^ C;
    }
    sbox
}

fn build_mds() -> [[u8; 8]; 8] {
    let mut mds = [[0u8; 8]; 8];
    for i in 0..8usize {
        for j in 0..8usize {
            mds[i][j] = ginv((i ^ (8 + j)) as u8);
        }
    }
    mds
}

fn build_t(mds: &[[u8; 8]; 8], sbox: &[u8; 256]) -> [[u64; 256]; 8] {
    // _T[r][x] = sum(gmul(MDS[i][r], SBOX[x]) << (8*i) for i in range(8))
    let mut t = [[0u64; 256]; 8];
    for r in 0..8usize {
        for x in 0..256usize {
            let mut value: u64 = 0;
            for i in 0..8usize {
                let prod = gmul(mds[i][r], sbox[x]) as u64;
                value |= prod << (8 * i);
            }
            t[r][x] = value;
        }
    }
    t
}

fn build_rc(sbox: &[u8; 256]) -> Vec<[u64; 8]> {
    let mut rc = Vec::with_capacity(ROUNDS);
    for r in 0..ROUNDS {
        let mut row = [0u64; 8];
        for c in 0..8usize {
            let mut value: u64 = 0;
            for i in 0..8usize {
                let idx = (67 * r + 31 * i + 8 * c + 1) & 255;
                let exp_idx = (r * 64 + 8 * c + i) % 255;
                let byte = sbox[idx] ^ exp_at(exp_idx);
                value |= (byte as u64) << (8 * i);
            }
            row[c] = value;
        }
        rc.push(row);
    }
    rc
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let sbox = build_sbox();
        let mds = build_mds();
        let t = build_t(&mds, &sbox);
        let rc = build_rc(&sbox);
        Tables { sbox, mds, t, rc }
    })
}

/// The 256-entry substitution box.
pub fn sbox() -> &'static [u8; 256] {
    &tables().sbox
}

/// The 8x8 Cauchy MDS matrix over GF(2^8).
pub fn mds() -> &'static [[u8; 8]; 8] {
    &tables().mds
}

/// T-tables T0..T7 (each 256 x u64), returned as a slice of 8 tables.
pub fn t_tables() -> &'static [[u64; 256]; 8] {
    &tables().t
}

/// Per-round constants (ROUNDS x 8 columns).
pub fn round_constants() -> &'static [[u64; 8]] {
    &tables().rc
}

/// Readable reference implementation (shift/mask form); this is the
/// permutation's ground truth and is used throughout the crate.
pub fn perm_reference(cols: [u64; 8]) -> [u64; 8] {
    let t = t_tables();
    let (t0, t1, t2, t3, t4, t5, t6, t7) = (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5], &t[6], &t[7]);
    let mut cols = cols;
    for rc in round_constants() {
        let [c0, c1, c2, c3, c4, c5, c6, c7] = cols;
        cols = [
            t0[(c0 & 255) as usize]
                ^ t1[((c1 >> 8) & 255) as usize]
                ^ t2[((c2 >> 16) & 255) as usize]
                ^ t3[((c3 >> 24) & 255) as usize]
                ^ t4[((c4 >> 32) & 255) as usize]
                ^ t5[((c5 >> 40) & 255) as usize]
                ^ t6[((c6 >> 48) & 255) as usize]
                ^ t7[(c7 >> 56) as usize]
                ^ rc[0],
            t0[(c1 & 255) as usize]
                ^ t1[((c2 >> 8) & 255) as usize]
                ^ t2[((c3 >> 16) & 255) as usize]
                ^ t3[((c4 >> 24) & 255) as usize]
                ^ t4[((c5 >> 32) & 255) as usize]
                ^ t5[((c6 >> 40) & 255) as usize]
                ^ t6[((c7 >> 48) & 255) as usize]
                ^ t7[(c0 >> 56) as usize]
                ^ rc[1],
            t0[(c2 & 255) as usize]
                ^ t1[((c3 >> 8) & 255) as usize]
                ^ t2[((c4 >> 16) & 255) as usize]
                ^ t3[((c5 >> 24) & 255) as usize]
                ^ t4[((c6 >> 32) & 255) as usize]
                ^ t5[((c7 >> 40) & 255) as usize]
                ^ t6[((c0 >> 48) & 255) as usize]
                ^ t7[(c1 >> 56) as usize]
                ^ rc[2],
            t0[(c3 & 255) as usize]
                ^ t1[((c4 >> 8) & 255) as usize]
                ^ t2[((c5 >> 16) & 255) as usize]
                ^ t3[((c6 >> 24) & 255) as usize]
                ^ t4[((c7 >> 32) & 255) as usize]
                ^ t5[((c0 >> 40) & 255) as usize]
                ^ t6[((c1 >> 48) & 255) as usize]
                ^ t7[(c2 >> 56) as usize]
                ^ rc[3],
            t0[(c4 & 255) as usize]
                ^ t1[((c5 >> 8) & 255) as usize]
                ^ t2[((c6 >> 16) & 255) as usize]
                ^ t3[((c7 >> 24) & 255) as usize]
                ^ t4[((c0 >> 32) & 255) as usize]
                ^ t5[((c1 >> 40) & 255) as usize]
                ^ t6[((c2 >> 48) & 255) as usize]
                ^ t7[(c3 >> 56) as usize]
                ^ rc[4],
            t0[(c5 & 255) as usize]
                ^ t1[((c6 >> 8) & 255) as usize]
                ^ t2[((c7 >> 16) & 255) as usize]
                ^ t3[((c0 >> 24) & 255) as usize]
                ^ t4[((c1 >> 32) & 255) as usize]
                ^ t5[((c2 >> 40) & 255) as usize]
                ^ t6[((c3 >> 48) & 255) as usize]
                ^ t7[(c4 >> 56) as usize]
                ^ rc[5],
            t0[(c6 & 255) as usize]
                ^ t1[((c7 >> 8) & 255) as usize]
                ^ t2[((c0 >> 16) & 255) as usize]
                ^ t3[((c1 >> 24) & 255) as usize]
                ^ t4[((c2 >> 32) & 255) as usize]
                ^ t5[((c3 >> 40) & 255) as usize]
                ^ t6[((c4 >> 48) & 255) as usize]
                ^ t7[(c5 >> 56) as usize]
                ^ rc[6],
            t0[(c7 & 255) as usize]
                ^ t1[((c0 >> 8) & 255) as usize]
                ^ t2[((c1 >> 16) & 255) as usize]
                ^ t3[((c2 >> 24) & 255) as usize]
                ^ t4[((c3 >> 32) & 255) as usize]
                ^ t5[((c4 >> 40) & 255) as usize]
                ^ t6[((c5 >> 48) & 255) as usize]
                ^ t7[(c6 >> 56) as usize]
                ^ rc[7],
        ];
    }
    cols
}

/// Apply the 12-round 512-bit permutation to eight 64-bit columns.
pub fn perm(cols: [u64; 8]) -> [u64; 8] {
    perm_reference(cols)
}

/// Unpack a 64-byte little-endian state into 8 u64 columns.
pub fn unpack_state(state: &[u8; 64]) -> [u64; 8] {
    let mut cols = [0u64; 8];
    for (i, c) in cols.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&state[i * 8..i * 8 + 8]);
        *c = u64::from_le_bytes(buf);
    }
    cols
}

/// Pack 8 u64 columns into a 64-byte little-endian state.
pub fn pack_state(cols: &[u64; 8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, c) in cols.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&c.to_le_bytes());
    }
    out
}

/// In-place permutation of a 64-byte state (little-endian packed columns).
pub fn p(state: &mut [u8; 64]) {
    let cols = unpack_state(state);
    let out = perm(cols);
    *state = pack_state(&out);
}

/// XOR `data` into `state` starting at `offset` (byte-wise; endianness does
/// not matter for XOR of equal-length byte strings).
pub fn xor_into(state: &mut [u8], offset: usize, data: &[u8]) {
    for (i, byte) in data.iter().enumerate() {
        state[offset + i] ^= byte;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_properties() {
        let sbox = sbox();
        let mut seen = [false; 256];
        for &v in sbox.iter() {
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|&b| b));
        for x in 0..256usize {
            assert_ne!(sbox[x], x as u8);
            assert_ne!(sbox[x], (x as u8) ^ 255);
        }
    }

    #[test]
    fn perm_is_deterministic_and_nontrivial() {
        let cols = [0u64, 1, 2, 3, 4, 5, 6, 7];
        let out1 = perm(cols);
        let out2 = perm(cols);
        assert_eq!(out1, out2);
        assert_ne!(out1, cols);
    }
}
