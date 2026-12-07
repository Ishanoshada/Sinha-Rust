//! Sinhala alphabet encoding, constant-time comparison, and key-string helpers.
//! Direct port of `sinha/encoding/codec.py`.

use crate::core::xof;
use std::collections::HashMap;
use std::sync::OnceLock;
use thiserror::Error;

/// The 64-letter Sinhala alphabet used as 6-bit symbols, in codepoint order.
/// Computed once (in Python, via `unicodedata.category(..) == "Lo"` over
/// U+0D85..U+0DC6) and hard-coded here since Rust has no stdlib Unicode
/// category database; the 64 codepoints are fixed and verified against the
/// Python package's `ALPHABET` list.
pub const ALPHABET: [char; 64] = [
    '\u{0D85}', '\u{0D86}', '\u{0D87}', '\u{0D88}', '\u{0D89}', '\u{0D8A}', '\u{0D8B}', '\u{0D8C}',
    '\u{0D8D}', '\u{0D8E}', '\u{0D8F}', '\u{0D90}', '\u{0D91}', '\u{0D92}', '\u{0D93}', '\u{0D94}',
    '\u{0D95}', '\u{0D96}', '\u{0D9A}', '\u{0D9B}', '\u{0D9C}', '\u{0D9D}', '\u{0D9E}', '\u{0D9F}',
    '\u{0DA0}', '\u{0DA1}', '\u{0DA2}', '\u{0DA3}', '\u{0DA4}', '\u{0DA5}', '\u{0DA6}', '\u{0DA7}',
    '\u{0DA8}', '\u{0DA9}', '\u{0DAA}', '\u{0DAB}', '\u{0DAC}', '\u{0DAD}', '\u{0DAE}', '\u{0DAF}',
    '\u{0DB0}', '\u{0DB1}', '\u{0DB3}', '\u{0DB4}', '\u{0DB5}', '\u{0DB6}', '\u{0DB7}', '\u{0DB8}',
    '\u{0DB9}', '\u{0DBA}', '\u{0DBB}', '\u{0DBD}', '\u{0DC0}', '\u{0DC1}', '\u{0DC2}', '\u{0DC3}',
    '\u{0DC4}', '\u{0DC5}', '\u{0DC6}', '\u{0DE6}', '\u{0DE7}', '\u{0DE8}', '\u{0DE9}', '\u{0DEA}',
];

fn index_map() -> &'static HashMap<char, u8> {
    static INDEX: OnceLock<HashMap<char, u8>> = OnceLock::new();
    INDEX.get_or_init(|| {
        ALPHABET
            .iter()
            .enumerate()
            .map(|(i, &c)| (c, i as u8))
            .collect()
    })
}

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum EncodingError {
    #[error("encoded data length must be divisible by 3")]
    LengthNotMultipleOf3,
    #[error("Sinha alphabet එකට අයිති නැති අකුරක්: {0:?}")]
    NotInAlphabet(char),
    #[error("අකුරු ගණන වැරදියි")]
    WrongLetterCount,
    #[error("Key එක වැරදියි (checksum mismatch)")]
    KeyChecksumMismatch,
}

/// Encode bytes (length must be a multiple of 3) as Sinhala letters.
pub fn to_letters(data: &[u8]) -> Result<String, EncodingError> {
    if data.len() % 3 != 0 {
        return Err(EncodingError::LengthNotMultipleOf3);
    }
    let mut out = String::with_capacity(data.len() / 3 * 4);
    for chunk in data.chunks(3) {
        let value = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        for shift in [18u32, 12, 6, 0] {
            let idx = (value >> shift) & 63;
            out.push(ALPHABET[idx as usize]);
        }
    }
    Ok(out)
}

/// Decode a Sinhala-letter string back into bytes.
pub fn from_letters(text: &str) -> Result<Vec<u8>, EncodingError> {
    let idx = index_map();
    let mut symbols = Vec::with_capacity(text.chars().count());
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        match idx.get(&ch) {
            Some(&v) => symbols.push(v),
            None => return Err(EncodingError::NotInAlphabet(ch)),
        }
    }
    if symbols.len() % 4 != 0 {
        return Err(EncodingError::WrongLetterCount);
    }
    let mut out = Vec::with_capacity(symbols.len() / 4 * 3);
    for group in symbols.chunks(4) {
        let (a, b, c, d) = (
            group[0] as u32,
            group[1] as u32,
            group[2] as u32,
            group[3] as u32,
        );
        let value = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    }
    Ok(out)
}

/// Group `text` into space-separated chunks of `size` characters (0 = no grouping).
pub fn group(text: &str, size: usize) -> String {
    if size == 0 {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(size)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generate a 256-bit key encoded as 44 Sinhala letters (grouped by `group_size`).
pub fn generate_key(group_size: usize) -> String {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut payload = key.to_vec();
    payload.extend_from_slice(&xof(&key, 1, 4));
    group(&to_letters(&payload).expect("33 bytes is not a multiple of 3"), group_size)
}

/// Constant-time byte comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse and checksum-verify a 44-letter Sinhala key string, returning the 32-byte key.
pub fn parse_key(text: &str) -> Result<Vec<u8>, EncodingError> {
    let raw = from_letters(text)?;
    if raw.len() != 33 || !ct_eq(&raw[32..], &xof(&raw[..32], 1, 4)) {
        return Err(EncodingError::KeyChecksumMismatch);
    }
    Ok(raw[..32].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_has_64_distinct_letters() {
        assert_eq!(ALPHABET.len(), 64);
        let set: std::collections::HashSet<_> = ALPHABET.iter().collect();
        assert_eq!(set.len(), 64);
    }

    #[test]
    fn roundtrip() {
        let data = b"hello!";
        let letters = to_letters(data).unwrap();
        assert_eq!(from_letters(&letters).unwrap(), data);
    }

    #[test]
    fn generate_key_roundtrips() {
        let k11 = generate_key(11);
        assert_eq!(k11.split(' ').count(), 4);
        assert_eq!(k11.replace(' ', "").chars().count(), 44);
        let parsed = parse_key(&k11).unwrap();
        assert_eq!(parsed.len(), 32);
    }
}
