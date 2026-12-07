//! GF(2^8) arithmetic with irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
//!
//! Direct port of `sinha/core/gf.py`.

use std::sync::OnceLock;

struct Tables {
    exp: [u16; 510],
    log: [u16; 256],
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u16; 510];
        let mut log = [0u16; 256];
        let mut x: u32 = 1;
        for i in 0..255usize {
            exp[i] = x as u16;
            log[x as usize] = i as u16;
            x <<= 1;
            if x & 256 != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..510usize {
            exp[i] = exp[i - 255];
        }
        Tables { exp, log }
    })
}

/// Multiply two bytes in GF(2^8).
pub fn gmul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let t = tables();
        let idx = t.log[a as usize] as usize + t.log[b as usize] as usize;
        t.exp[idx] as u8
    }
}

/// Multiplicative inverse in GF(2^8), with ginv(0) == 0.
pub fn ginv(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        let t = tables();
        t.exp[255 - t.log[a as usize] as usize] as u8
    }
}

/// Exposes the EXP table's first 255 entries (used by the permutation's round
/// constants, matching the Python module's `_EXP` import).
pub fn exp_at(i: usize) -> u8 {
    tables().exp[i] as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_axioms() {
        assert_eq!(ginv(0), 0);
        for a in 1u16..256 {
            let a = a as u8;
            let inv = ginv(a);
            assert_eq!(gmul(a, inv), 1);
            assert_eq!(gmul(inv, a), 1);
            assert_eq!(gmul(a, 0), 0);
            assert_eq!(gmul(0, a), 0);
            assert_eq!(gmul(a, 1), a);
        }
        assert_eq!(gmul(0x57, 0x83), gmul(0x83, 0x57));
    }
}
