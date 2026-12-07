//! Non-cryptographic universal polynomial rolling hash mod (2^61 - 1).
//! Direct port of `sinha/hashing/rolling.py`.

use crate::core::text::AsSinhaBytes;
use crate::core::xof;
use rand::RngCore;

pub const DOM_ROLL: u8 = 10;
pub const P61: u64 = (1u64 << 61) - 1;
const A64: u64 = 0x9E3779B97F4A7C15;

/// One of `str` text or raw bytes, mirroring the Python union type accepted
/// by `SinhaRoll`'s methods (`_vals` branches on `isinstance(value, str)`).
pub enum RollInput<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
}

impl<'a> From<&'a str> for RollInput<'a> {
    fn from(s: &'a str) -> Self {
        RollInput::Text(s)
    }
}
impl<'a> From<&'a [u8]> for RollInput<'a> {
    fn from(b: &'a [u8]) -> Self {
        RollInput::Bytes(b)
    }
}

fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

fn modpow(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut result: u64 = 1 % m;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mulmod(result, base, m);
        }
        base = mulmod(base, base, m);
        exp >>= 1;
    }
    result
}

/// Non-cryptographic polynomial hash for hash tables and text search.
pub struct SinhaRoll {
    pub base: u64,
    norm: bool,
}

impl SinhaRoll {
    /// `seed = None` in Python draws 16 random bytes; here pass `None` likewise.
    pub fn new(seed: Option<RollInput>, normalize: bool) -> Self {
        let raw: Vec<u8> = match seed {
            None => {
                let mut buf = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut buf);
                buf.to_vec()
            }
            Some(RollInput::Text(s)) => s.to_sinha_bytes(false),
            Some(RollInput::Bytes(b)) => b.to_vec(),
        };
        let digest = xof(&raw, 8, DOM_ROLL);
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&digest);
        let value = u64::from_be_bytes(buf);
        let base = value % (P61 - 1024) + 512;
        SinhaRoll {
            base,
            norm: normalize,
        }
    }

    fn vals(&self, value: RollInput) -> Vec<u64> {
        match value {
            RollInput::Text(s) => {
                let normalized;
                let s_ref: &str = if self.norm {
                    normalized = crate::core::text::nfc(s);
                    &normalized
                } else {
                    s
                };
                s_ref.chars().map(|c| c as u64 + 1).collect()
            }
            RollInput::Bytes(b) => b.iter().map(|&x| x as u64 + 1).collect(),
        }
    }

    pub fn hash(&self, value: RollInput) -> u64 {
        let mut result: u64 = 0;
        for item in self.vals(value) {
            result = ((result as u128 * self.base as u128 + item as u128) % P61 as u128) as u64;
        }
        result
    }

    pub fn bucket_of(value: u64, count: u64) -> u64 {
        let scaled = value.wrapping_mul(A64);
        ((scaled as u128 * count as u128) >> 64) as u64
    }

    pub fn bucket(&self, value: RollInput, count: u64) -> u64 {
        Self::bucket_of(self.hash(value), count)
    }

    /// Find all occurrences (by code-point index) of `pattern` in `text`.
    pub fn find_all(&self, text: &str, pattern: &str) -> Vec<usize> {
        let text_values: Vec<u64> = text.chars().map(|c| c as u64 + 1).collect();
        let pattern_values: Vec<u64> = pattern.chars().map(|c| c as u64 + 1).collect();
        let (text_size, pattern_size) = (text_values.len(), pattern_values.len());
        if pattern_size == 0 || pattern_size > text_size {
            return Vec::new();
        }
        let mut pattern_hash: u64 = 0;
        let mut window_hash: u64 = 0;
        for i in 0..pattern_size {
            pattern_hash =
                ((pattern_hash as u128 * self.base as u128 + pattern_values[i] as u128) % P61 as u128) as u64;
            window_hash =
                ((window_hash as u128 * self.base as u128 + text_values[i] as u128) % P61 as u128) as u64;
        }
        let leading = modpow(self.base, (pattern_size - 1) as u64, P61);
        let mut hits = Vec::new();
        for i in 0..=(text_size - pattern_size) {
            if window_hash == pattern_hash && text_values[i..i + pattern_size] == pattern_values[..] {
                hits.push(i);
            }
            if i + pattern_size < text_size {
                // (window_hash - text_values[i]*leading) * base + text_values[i+pattern_size] mod P61
                let sub = mulmod(text_values[i], leading, P61);
                let diff = ((window_hash as i128 - sub as i128).rem_euclid(P61 as i128)) as u64;
                window_hash = ((diff as u128 * self.base as u128 + text_values[i + pattern_size] as u128)
                    % P61 as u128) as u64;
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_with_seed() {
        let r1 = SinhaRoll::new(Some(RollInput::Text("fixed")), true);
        let r2 = SinhaRoll::new(Some(RollInput::Text("fixed")), true);
        assert_eq!(r1.base, r2.base);
        assert_eq!(r1.hash(RollInput::Text("item")), r2.hash(RollInput::Text("item")));
    }

    #[test]
    fn find_all_basic() {
        let r = SinhaRoll::new(Some(RollInput::Text("fixed")), true);
        assert_eq!(r.find_all("abababa", "aba"), vec![0, 2, 4]);
        assert_eq!(r.find_all("aaaa", "aa"), vec![0, 1, 2]);
        assert_eq!(r.find_all("abc", ""), Vec::<usize>::new());
        assert_eq!(r.find_all("abc", "abcd"), Vec::<usize>::new());
    }

    #[test]
    fn bucket_matches_bucket_of() {
        let r = SinhaRoll::new(Some(RollInput::Text("fixed")), true);
        let h = r.hash(RollInput::Text("item"));
        assert_eq!(SinhaRoll::bucket_of(h, 128), r.bucket(RollInput::Text("item"), 128));
    }
}
