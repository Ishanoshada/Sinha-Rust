//! Duplex AEAD wrap, Padme length bucketing, and key/password secret helpers.
//! Direct port of `sinha/cipher/aead.py`.

use crate::core::permutation::{p, xor_into};
use crate::core::{xof, RATE};
use crate::encoding::codec::{parse_key, EncodingError};
use crate::kdf::passwords::estimate_entropy;
use crate::kdf::romix::{derive_key, MAX_LOGN, MAX_PASSES, MIN_LOGN};
use thiserror::Error;

pub const LABEL: &[u8] = b"SINHA3.1";
pub const MIN_BITS: f64 = 64.0;
pub const MIN_PAYLOAD: usize = 64;
const IV: &[u8] = b"SINHA-WRAP-v2\x00\x00\x00";

#[derive(Debug, Error)]
pub enum CipherError {
    #[error("password හෝ key (හෝ දෙකම) දෙන්න")]
    NeedPasswordOrKey,
    #[error("Password එක දුර්වලයි (≈{bits:.0} bits < {min}). generate_passphrase() හෝ key mode / dual mode (key= ද දෙන්න).", min = MIN_BITS as i64)]
    WeakPassword { bits: f64 },
    #[error("KDF cost පරාසයෙන් පිටත: logn {min}..{max_logn}, passes 1..{max_passes} (floor සඳහා unsafe_low_cost=True tests වලට පමණි)", max_logn = MAX_LOGN, max_passes = MAX_PASSES)]
    CostOutOfRange { min: u32 },
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    #[error("Sinha ciphertext එකක් නොවේ (දිග)")]
    TooShort,
    #[error("Decryption fail - password/key/cost වැරදියි හෝ data වෙනස් කර ඇත")]
    TagMismatch,
    #[error("Decryption fail - payload format වැරදියි")]
    PayloadFormat,
    #[error("plaintext is not valid UTF-8")]
    InvalidUtf8,
}

/// XOR-then-permute duplex construction; same function handles encrypt
/// (`decrypt_mode = false`) and decrypt (`decrypt_mode = true`).
pub fn wrap(key: &[u8], nonce: &[u8], ad: &[u8], data: &[u8], decrypt_mode: bool) -> (Vec<u8>, [u8; 16]) {
    let mut state = [0u8; 64];
    {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(nonce);
        v.extend_from_slice(key);
        v.extend_from_slice(IV);
        state.copy_from_slice(&v);
    }
    p(&mut state);
    xor_into(&mut state, 32, key);

    let mut ad_padded = ad.to_vec();
    ad_padded.push(0x80);
    let pad = (RATE - ad_padded.len() % RATE) % RATE;
    ad_padded.extend(std::iter::repeat(0u8).take(pad));
    for chunk in ad_padded.chunks(RATE) {
        xor_into(&mut state, 0, chunk);
        p(&mut state);
    }
    state[63] ^= 1;

    let mut out = Vec::with_capacity(data.len());
    let full = data.len() - data.len() % RATE;
    for i in (0..full).step_by(RATE) {
        let block = &data[i..i + RATE];
        let mut encrypted = [0u8; RATE];
        for j in 0..RATE {
            encrypted[j] = block[j] ^ state[j];
        }
        out.extend_from_slice(&encrypted);
        if decrypt_mode {
            state[..RATE].copy_from_slice(block);
        } else {
            state[..RATE].copy_from_slice(&encrypted);
        }
        p(&mut state);
    }
    let tail = &data[full..];
    let size = tail.len();
    let mut encrypted_tail = vec![0u8; size];
    for j in 0..size {
        encrypted_tail[j] = tail[j] ^ state[j];
    }
    out.extend_from_slice(&encrypted_tail);
    if decrypt_mode {
        state[..size].copy_from_slice(tail);
    } else {
        state[..size].copy_from_slice(&encrypted_tail);
    }
    state[size] ^= 0x80;
    xor_into(&mut state, 16, key);
    p(&mut state);

    let mut tag = [0u8; 16];
    for j in 0..16 {
        tag[j] = state[48 + j] ^ key[16 + j];
    }
    (out, tag)
}

/// Padmé length bucketing: round `length` up so at most the top few bits of
/// length are ever revealed.
pub fn padme(length: usize) -> usize {
    if length < 2 {
        return length;
    }
    let exponent = 63 - (length as u64).leading_zeros() as i64; // bit_length() - 1
    let significant = 64 - (exponent as u64).leading_zeros() as i64; // exponent.bit_length()
    let shift = (exponent - significant).max(0) as u32;
    let mask: usize = (1usize << shift) - 1;
    (length + mask) & !mask
}

pub fn payload_len(plaintext_length: usize) -> usize {
    let payload = MIN_PAYLOAD.max(padme(4 + plaintext_length));
    payload + ((3 - payload % 3) % 3)
}

pub fn check_cost(
    has_password: bool,
    logn: u32,
    passes: u32,
    unsafe_low_cost: bool,
) -> Result<(), CipherError> {
    if !has_password {
        return Ok(());
    }
    let minimum = if unsafe_low_cost { 8 } else { MIN_LOGN };
    if !(minimum <= logn && logn <= MAX_LOGN && 1 <= passes && passes <= MAX_PASSES) {
        return Err(CipherError::CostOutOfRange { min: minimum });
    }
    Ok(())
}

/// Resolve the 32-byte secret from a password and/or a parsed Sinhala key
/// string, applying the password-strength floor unless `allow_weak`.
pub fn secret(
    password: Option<&str>,
    key: Option<&str>,
    salt: &[u8],
    logn: u32,
    passes: u32,
    enforce: bool,
    allow_weak: bool,
) -> Result<Vec<u8>, CipherError> {
    if password.is_none() && key.is_none() {
        return Err(CipherError::NeedPasswordOrKey);
    }
    let keyfile = match key {
        Some(k) => Some(parse_key(k)?),
        None => None,
    };
    let password = match password {
        Some(p) => p,
        None => return Ok(keyfile.expect("key present when password is None")),
    };
    if keyfile.is_none() && enforce && !allow_weak {
        let bits = estimate_entropy(password);
        if bits < MIN_BITS {
            return Err(CipherError::WeakPassword { bits });
        }
    }
    let derived = derive_key(password.as_bytes(), salt, logn, passes);
    match keyfile {
        None => Ok(derived),
        Some(kf) => {
            let mut combined = derived;
            combined.extend_from_slice(&kf);
            Ok(xof(&combined, 32, 7))
        }
    }
}

/// Associated data bound into the AEAD: label, mode byte, cost bytes, salt, nonce.
pub fn ad(password: Option<&str>, key: Option<&str>, logn: u32, passes: u32, salt: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mode: u8 = (password.is_some() as u8) + 2 * (key.is_some() as u8);
    let (cost_log, cost_passes) = if password.is_some() {
        (logn as u8, passes as u8)
    } else {
        (0u8, 0u8)
    };
    let mut out = Vec::with_capacity(LABEL.len() + 3 + salt.len() + nonce.len());
    out.extend_from_slice(LABEL);
    out.push(mode);
    out.push(cost_log);
    out.push(cost_passes);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn wrap_kat() {
        let key: Vec<u8> = (0..32u16).map(|i| i as u8).collect();
        let nonce: Vec<u8> = (100..116u16).map(|i| i as u8).collect();
        let cases: [(usize, &str, &str); 7] = [
            (0, "", "01fc5db24aa4d48d56bcd0be8c25e0b1"),
            (1, "ae", "35425012a28a828d959f6ea0af751572"),
            (15, "bd71765d72392062c88749ce930c42", "5dc816bc44ce90855dfc5d19aa93239f"),
            (16, "99884726e62b875c4092431dd86b1ec6", "a384c4b4131c2a991ef5dd1c1b55d5b5"),
            (17, "96d8e665b04c99e2dab05154e53eedd671", "278e230416057e391d4d7b4fdb367b7c"),
            (64, "b92f3eeb2e7ba92d24ade25c09d356fcbd21a83967d91e0e2063c9cbbab044f5c33dec6f95d17ef296e07cc37824ef6b56f13a2c13b8d59df0d092e76dce7af1", "c43dcd80e94dc6bb8a0fb8eed5a8336d"),
            (100, "e845cdbb4ae796635b1f687d8c0c70592a0697c83792ca2f5a3233fc3ec557f83910db1551005faa0bee201c6f97a495a3b3a61fe25e7d8143426a13e0edd4b6894e321e1dffcdd43a5d23f9744b3548244f3181a18dc2e90eba19cdd5879f83585ae60a", "86902dd19645b3689fa9d2b10a168515"),
        ];
        for (n, ct_hex, tag_hex) in cases {
            let data: Vec<u8> = (0..n).map(|i| ((i * 7) % 256) as u8).collect();
            let ad_bytes = b"ad".repeat(n);
            let (ct, tag) = wrap(&key, &nonce, &ad_bytes, &data, false);
            assert_eq!(hex(&ct), ct_hex, "n={}", n);
            assert_eq!(hex(&tag), tag_hex, "n={}", n);
            let (plain, _) = wrap(&key, &nonce, &ad_bytes, &ct, true);
            assert_eq!(plain, data, "roundtrip n={}", n);
        }
    }

    #[test]
    fn padme_small_values_are_identity() {
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
    }
}
