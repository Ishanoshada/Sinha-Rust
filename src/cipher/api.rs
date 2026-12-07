//! Public authenticated encryption functions and `SinhaCipher` convenience type.
//! Direct port of `sinha/cipher/api.py`.

use super::aead::{ad, check_cost, payload_len, secret, wrap, CipherError, MIN_PAYLOAD};
use crate::core::TAG_LEN;
use crate::encoding::codec::{ct_eq, from_letters, group, to_letters};
use crate::kdf::MIN_LOGN;
use rand::RngCore;

fn os_random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// Encrypt text or bytes, returning a grouped Sinhala-letter ciphertext.
#[allow(clippy::too_many_arguments)]
pub fn encrypt(
    plaintext: &[u8],
    password: Option<&str>,
    key: Option<&str>,
    logn: u32,
    passes: u32,
    group_size: usize,
    allow_weak: bool,
    unsafe_low_cost: bool,
) -> Result<String, CipherError> {
    check_cost(password.is_some(), logn, passes, unsafe_low_cost)?;
    let data = plaintext;
    let salt = os_random(16);
    let nonce = os_random(16);
    let secret_bytes = secret(password, key, &salt, logn, passes, true, allow_weak)?;
    let mut payload = (data.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(data);
    let target = payload_len(data.len());
    payload.extend(std::iter::repeat(0u8).take(target - payload.len()));
    let ad_bytes = ad(password, key, logn, passes, &salt, &nonce);
    let (ciphertext, tag) = wrap(&secret_bytes, &nonce, &ad_bytes, &payload, false);

    let mut raw = Vec::with_capacity(salt.len() + nonce.len() + ciphertext.len() + tag.len());
    raw.extend_from_slice(&salt);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&ciphertext);
    raw.extend_from_slice(&tag);
    Ok(group(&to_letters(&raw)?, group_size))
}

/// Authenticate and decrypt a Sinhala-letter ciphertext, returning raw bytes.
pub fn decrypt(
    text: &str,
    password: Option<&str>,
    key: Option<&str>,
    logn: u32,
    passes: u32,
    unsafe_low_cost: bool,
) -> Result<Vec<u8>, CipherError> {
    check_cost(password.is_some(), logn, passes, unsafe_low_cost)?;
    let raw = from_letters(text)?;
    if raw.len() < 48 + MIN_PAYLOAD {
        return Err(CipherError::TooShort);
    }
    let salt = &raw[..16];
    let nonce = &raw[16..32];
    let ciphertext = &raw[32..raw.len() - TAG_LEN];
    let tag = &raw[raw.len() - TAG_LEN..];
    let secret_bytes = secret(password, key, salt, logn, passes, false, true)?;
    let ad_bytes = ad(password, key, logn, passes, salt, nonce);
    let (payload, expected_tag) = wrap(&secret_bytes, nonce, &ad_bytes, ciphertext, true);
    if !ct_eq(tag, &expected_tag) {
        return Err(CipherError::TagMismatch);
    }
    let mut size_buf = [0u8; 4];
    size_buf.copy_from_slice(&payload[..4]);
    let size = u32::from_be_bytes(size_buf) as usize;
    let trailing_nonzero = payload.get(4 + size..).map(|t| t.iter().any(|&b| b != 0)).unwrap_or(true);
    if 4 + size > payload.len() || trailing_nonzero || raw.len() != 48 + payload_len(size) {
        return Err(CipherError::PayloadFormat);
    }
    Ok(payload[4..4 + size].to_vec())
}

/// Convenience wrapper over [`decrypt`] that also UTF-8 decodes the plaintext.
pub fn decrypt_str(
    text: &str,
    password: Option<&str>,
    key: Option<&str>,
    logn: u32,
    passes: u32,
    unsafe_low_cost: bool,
) -> Result<String, CipherError> {
    let bytes = decrypt(text, password, key, logn, passes, unsafe_low_cost)?;
    String::from_utf8(bytes).map_err(|_| CipherError::InvalidUtf8)
}

/// Convenience object that reuses the same password/key configuration.
pub struct SinhaCipher {
    pub password: Option<String>,
    pub key: Option<String>,
    pub logn: u32,
    pub passes: u32,
    pub allow_weak: bool,
    pub unsafe_low_cost: bool,
}

impl SinhaCipher {
    pub fn new(password: Option<&str>) -> Self {
        SinhaCipher {
            password: password.map(String::from),
            key: None,
            logn: MIN_LOGN,
            passes: 1,
            allow_weak: false,
            unsafe_low_cost: false,
        }
    }

    pub fn with_key(mut self, key: &str) -> Self {
        self.key = Some(key.to_string());
        self
    }

    pub fn encrypt(&self, plaintext: &[u8], group_size: usize) -> Result<String, CipherError> {
        encrypt(
            plaintext,
            self.password.as_deref(),
            self.key.as_deref(),
            self.logn,
            self.passes,
            group_size,
            self.allow_weak,
            self.unsafe_low_cost,
        )
    }

    pub fn decrypt(&self, ciphertext: &str) -> Result<Vec<u8>, CipherError> {
        decrypt(
            ciphertext,
            self.password.as_deref(),
            self.key.as_deref(),
            self.logn,
            self.passes,
            self.unsafe_low_cost,
        )
    }

    pub fn decrypt_str(&self, ciphertext: &str) -> Result<String, CipherError> {
        decrypt_str(
            ciphertext,
            self.password.as_deref(),
            self.key.as_deref(),
            self.logn,
            self.passes,
            self.unsafe_low_cost,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_password() {
        let ct = encrypt(b"hello world", Some("correct horse battery staple frog"), None, 8, 1, 8, false, true).unwrap();
        let pt = decrypt_str(&ct, Some("correct horse battery staple frog"), None, 8, 1, true).unwrap();
        assert_eq!(pt, "hello world");
    }

    #[test]
    fn wrong_password_fails() {
        let ct = encrypt(b"secret", Some("correct horse battery staple frog"), None, 8, 1, 8, false, true).unwrap();
        assert!(decrypt(&ct, Some("wrong password entirely now"), None, 8, 1, true).is_err());
    }

    #[test]
    fn roundtrip_with_key() {
        let key = crate::encoding::generate_key(0);
        let ct = encrypt(b"via key", None, Some(&key), 8, 1, 8, false, true).unwrap();
        let pt = decrypt_str(&ct, None, Some(&key), 8, 1, true).unwrap();
        assert_eq!(pt, "via key");
    }
}
