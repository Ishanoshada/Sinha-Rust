//! Single-symbol error detection and correction over GF(2^6) for Sinhala letters.
//! Direct port of `sinha/encoding/checks.py`.

use super::codec::{EncodingError, ALPHABET};
use std::sync::OnceLock;

struct Tables6 {
    exp: [u8; 126],
    log: [u8; 64],
}

fn tables6() -> &'static Tables6 {
    static TABLES: OnceLock<Tables6> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 126];
        let mut log = [0u8; 64];
        let mut x: u32 = 1;
        for i in 0..63usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 64 != 0 {
                x ^= 0x43;
            }
        }
        for i in 63..126usize {
            exp[i] = exp[i - 63];
        }
        Tables6 { exp, log }
    })
}

fn gm(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let t = tables6();
        t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
    }
}

fn index_of(c: char) -> Option<u8> {
    ALPHABET.iter().position(|&a| a == c).map(|i| i as u8)
}

fn symbols(text: &str) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::new();
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        match index_of(ch) {
            Some(v) => out.push(v),
            None => return Err(EncodingError::NotInAlphabet(ch)),
        }
    }
    Ok(out)
}

fn parity(symbols: &[u8]) -> (u8, u8) {
    let t = tables6();
    let (mut p0, mut p1) = (0u8, 0u8);
    for (i, &value) in symbols.iter().enumerate() {
        p0 ^= value;
        p1 ^= gm(value, t.exp[i % 63]);
    }
    (p0, p1)
}

/// Compute the 2-letter GF(2^6) check code for a Sinhala-alphabet string.
pub fn check_letters(text: &str) -> Result<String, EncodingError> {
    let (p0, p1) = parity(&symbols(text)?);
    Ok(format!("{}{}", ALPHABET[p0 as usize], ALPHABET[p1 as usize]))
}

/// Append the 2-letter GF(2^6) check code to `text`.
pub fn with_check(text: &str) -> Result<String, EncodingError> {
    Ok(format!("{}{}", text, check_letters(text)?))
}

/// Return true if `text` has a valid 2-letter check suffix.
pub fn verify_check(text: &str) -> bool {
    let syms = match symbols(text) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if syms.len() < 2 {
        return false;
    }
    let (data, tail) = syms.split_at(syms.len() - 2);
    parity(data) == (tail[0], tail[1])
}

/// Result of a single-symbol correction attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrectStatus {
    Ok,
    CorrectedAt(String),
    Uncorrectable,
}

impl CorrectStatus {
    pub fn as_str(&self) -> String {
        match self {
            CorrectStatus::Ok => "ok".to_string(),
            CorrectStatus::CorrectedAt(loc) => format!("corrected@{}", loc),
            CorrectStatus::Uncorrectable => "uncorrectable".to_string(),
        }
    }
}

/// Return `(fixed_text, status)` for a single-symbol correction attempt.
pub fn correct_check(text: &str) -> Result<(String, CorrectStatus), EncodingError> {
    let t = tables6();
    let syms = symbols(text)?;
    if syms.len() < 3 || syms.len() as i64 - 2 > 63 {
        return Ok((text.to_string(), CorrectStatus::Uncorrectable));
    }
    let (data, check) = syms.split_at(syms.len() - 2);
    let (check0, check1) = (check[0], check[1]);
    let (p0, p1) = parity(data);
    let (syndrome0, syndrome1) = (p0 ^ check0, p1 ^ check1);
    if syndrome0 == 0 && syndrome1 == 0 {
        return Ok((text.to_string(), CorrectStatus::Ok));
    }
    let mut fixed = syms.clone();
    let location: String;
    if syndrome1 == 0 {
        let n = fixed.len();
        fixed[n - 2] ^= syndrome0;
        location = "check0".to_string();
    } else if syndrome0 == 0 {
        let n = fixed.len();
        fixed[n - 1] ^= syndrome1;
        location = "check1".to_string();
    } else {
        let diff = t.log[syndrome1 as usize] as i64 - t.log[syndrome0 as usize] as i64;
        let index = diff.rem_euclid(63) as usize;
        if index >= data.len() {
            return Ok((text.to_string(), CorrectStatus::Uncorrectable));
        }
        fixed[index] ^= syndrome0;
        location = index.to_string();
    }
    let fixed_text: String = fixed.iter().map(|&v| ALPHABET[v as usize]).collect();
    Ok((fixed_text, CorrectStatus::CorrectedAt(location)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_roundtrip() {
        let demo = "\u{0D9A}\u{0D9B}\u{0D9C}\u{0D9D}\u{0D9E}\u{0D85}\u{0D86}"; // කඛගඝඞඅආ
        let chk = check_letters(demo).unwrap();
        assert_eq!(chk.chars().count(), 2);
        let coded = with_check(demo).unwrap();
        assert_eq!(coded, format!("{}{}", demo, chk));
        assert!(verify_check(&coded));
        assert_eq!(correct_check(&coded).unwrap(), (coded.clone(), CorrectStatus::Ok));
    }
}
