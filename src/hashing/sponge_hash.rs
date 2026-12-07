//! Sinha sponge hash, MAC, and human-comparable fingerprint.
//! Direct port of `sinha/hashing/sponge_hash.py`.

use crate::core::permutation::{p, xor_into};
use crate::core::text::AsSinhaBytes;
use crate::core::RATE;
use crate::encoding::codec::{group, to_letters};

pub const DOM_HASH: u8 = 8;
pub const DOM_MAC: u8 = 9;
pub const HASH_LETTERS: usize = 43;

/// `raw` is padded to a multiple of 3 bytes, then the first `count` Sinhala
/// letters of its encoding are returned.
fn letters_from(raw: &[u8], count: usize) -> String {
    let pad = (3 - raw.len() % 3) % 3;
    let mut padded = raw.to_vec();
    padded.extend(std::iter::repeat(0u8).take(pad));
    let text = to_letters(&padded).expect("padded to a multiple of 3");
    text.chars().take(count).collect()
}

/// Streaming sponge hash; domain 8 is hash and domain 9 is MAC.
///
/// The object stores a default `normalize` flag (set at construction, as in
/// the Python class) used by the no-suffix `update`/`update_text` calls;
/// `update_bytes` always absorbs raw bytes with no normalization, matching
/// the Python `_bytes()` helper's behavior on an already-`bytes` argument.
#[derive(Clone)]
pub struct SinhaHash {
    state: [u8; 64],
    buf: Vec<u8>,
    norm: bool,
}

impl SinhaHash {
    pub fn new_with_domain(domain: u8, normalize: bool) -> Self {
        let mut state = [0u8; 64];
        state[48..56].copy_from_slice(b"SINHA-v2");
        state[56] = domain;
        state[57] = RATE as u8;
        p(&mut state);
        SinhaHash {
            state,
            buf: Vec::new(),
            norm: normalize,
        }
    }

    pub fn new() -> Self {
        Self::new_with_domain(DOM_HASH, true)
    }

    /// Construct from data (text or bytes), matching the Python constructor
    /// which calls `update` immediately if `data` is non-empty.
    pub fn from_data(data: impl AsSinhaBytes, domain: u8, normalize: bool) -> Self {
        let mut h = Self::new_with_domain(domain, normalize);
        let bytes = data.to_sinha_bytes(normalize);
        if !bytes.is_empty() {
            h.update_bytes(&bytes);
        }
        h
    }

    /// Absorb raw bytes with no further normalization (bytes are never
    /// normalized in the Python implementation either).
    pub fn update_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(data);
        let size = self.buf.len() - self.buf.len() % RATE;
        for i in (0..size).step_by(RATE) {
            let chunk: Vec<u8> = self.buf[i..i + RATE].to_vec();
            xor_into(&mut self.state, 0, &chunk);
            p(&mut self.state);
        }
        self.buf.drain(..size);
        self
    }

    /// Absorb text or bytes, normalizing per the object's stored `normalize`
    /// flag (set at construction) -- mirrors `SinhaHash.update` in Python.
    pub fn update(&mut self, data: impl AsSinhaBytes) -> &mut Self {
        let bytes = data.to_sinha_bytes(self.norm);
        self.update_bytes(&bytes)
    }

    pub fn copy(&self) -> Self {
        self.clone()
    }

    pub fn digest(&self, nbytes: usize) -> Vec<u8> {
        let mut state = self.state;
        let mut last = self.buf.clone();
        last.push(0x80);
        let pad = (RATE - last.len() % RATE) % RATE;
        last.extend(std::iter::repeat(0u8).take(pad));
        for chunk in last.chunks(RATE) {
            xor_into(&mut state, 0, chunk);
            p(&mut state);
        }
        let mut out = Vec::with_capacity(nbytes);
        while out.len() < nbytes {
            out.extend_from_slice(&state[..RATE]);
            p(&mut state);
        }
        out.truncate(nbytes);
        out
    }

    pub fn letters(&self, n: usize, group_size: usize) -> String {
        // 3 * ceil(n/4) matches Python's `3 * -(-n // 4)`.
        let nbytes = 3 * ((n + 3) / 4);
        group(&letters_from(&self.digest(nbytes), n), group_size)
    }
}

impl Default for SinhaHash {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash `data` into `letters` Sinhala characters.
pub fn sinha_hash(
    data: impl AsSinhaBytes,
    letters_count: usize,
    group_size: usize,
    normalize: bool,
) -> String {
    SinhaHash::from_data(data, DOM_HASH, normalize).letters(letters_count, group_size)
}

/// Return a short human-comparable fingerprint (not collision-resistant).
pub fn fingerprint(data: impl AsSinhaBytes, letters_count: usize) -> String {
    sinha_hash(data, letters_count, 0, true)
}

/// Compute a sponge-based MAC tag in Sinhala letters.
///
/// Matches `sinha_mac`: the key is absorbed un-normalized (length-prefixed)
/// under `DOM_MAC`, then `data` is normalized exactly once at the call site
/// (as Python's `_bytes(data)` does) before being absorbed as raw bytes.
pub fn sinha_mac(key: impl AsSinhaBytes, data: impl AsSinhaBytes, letters_count: usize) -> String {
    let key_bytes = key.to_sinha_bytes(false);
    let mut prefix = (key_bytes.len() as u32).to_be_bytes().to_vec();
    prefix.extend_from_slice(&key_bytes);
    let mut hasher = SinhaHash::from_data(prefix, DOM_MAC, false);
    let data_bytes = data.to_sinha_bytes(true);
    hasher.update_bytes(&data_bytes);
    hasher.letters(letters_count, 0)
}

/// Verify a MAC tag in constant time.
pub fn mac_verify(
    key: impl AsSinhaBytes,
    data: impl AsSinhaBytes,
    tag: &str,
    letters_count: usize,
) -> bool {
    let expected = sinha_mac(key, data, letters_count);
    let expected_chars: Vec<char> = expected.chars().collect();
    let tag_chars: Vec<char> = tag.chars().collect();
    if expected_chars.len() != tag_chars.len() {
        return false;
    }
    let mut diff: u32 = 0;
    for (l, r) in expected_chars.iter().zip(tag_chars.iter()) {
        diff |= *l as u32 ^ *r as u32;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_differs_by_input() {
        assert_ne!(sinha_hash("", 43, 0, true), sinha_hash("a", 43, 0, true));
        assert_ne!(sinha_hash("abc", 43, 0, true), sinha_hash("abd", 43, 0, true));
    }

    #[test]
    fn mac_roundtrip() {
        let tag = sinha_mac("k", "msg", 22);
        assert_eq!(tag.chars().count(), 22);
        assert!(mac_verify("k", "msg", &tag, 22));
        assert!(!mac_verify("k2", "msg", &tag, 22));
        assert!(!mac_verify("k", "other", &tag, 22));
    }

    #[test]
    fn streaming_matches_oneshot() {
        let mut h = SinhaHash::new();
        for ch in "hello".chars() {
            h.update(ch.to_string());
        }
        assert_eq!(h.letters(43, 0), sinha_hash("hello", 43, 0, true));
    }
}
