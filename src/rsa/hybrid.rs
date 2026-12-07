//! Hybrid public-key encryption: RSA-OAEP(session key) || nonce || Sinha AEAD || tag.
//! Direct port of `sinha/rsa/hybrid.py`.

use rand::RngCore;

use super::constants::{SinhaRSAError, WIRE};
use super::keys::{PrivateKey, PublicKey};
use super::oaep::{rsa_decrypt_key, rsa_encrypt_key};
use crate::cipher::aead::{padme, wrap, MIN_PAYLOAD};
use crate::core::TAG_LEN;
use crate::encoding::codec::{ct_eq, from_letters, group, to_letters};

fn pk_payload_len(plaintext_length: usize, key_size: usize) -> usize {
    let payload = MIN_PAYLOAD.max(padme(4 + plaintext_length));
    let total = key_size + 16 + payload + TAG_LEN;
    payload + ((3 - total % 3) % 3)
}

/// Encrypt text/bytes to `public`; only the matching private key can decrypt.
pub fn encrypt_pk(plaintext: &[u8], public: &PublicKey, group_size: usize) -> Result<String, SinhaRSAError> {
    let mut session_key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut session_key);
    let mut nonce = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let wrapped = rsa_encrypt_key(public, &session_key, WIRE)?;
    let mut payload = (plaintext.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(plaintext);
    let target = pk_payload_len(plaintext.len(), public.size);
    payload.extend(std::iter::repeat(0u8).take(target - payload.len()));
    let mut ad = WIRE.to_vec();
    ad.extend_from_slice(&wrapped);
    ad.extend_from_slice(&nonce);
    let (ciphertext, tag) = wrap(&session_key, &nonce, &ad, &payload, false);
    let mut raw = wrapped;
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&ciphertext);
    raw.extend_from_slice(&tag);
    Ok(group(&to_letters(&raw).expect("multiple of 3 by construction"), group_size))
}

/// Authenticate and decrypt; every failure raises the same uniform error.
pub fn decrypt_pk(text: &str, private: &PrivateKey) -> Result<Vec<u8>, SinhaRSAError> {
    let size = private.public.size;
    let raw = from_letters(text).map_err(|_| SinhaRSAError::DecryptionFail)?;
    if raw.len() < size + 16 + MIN_PAYLOAD + TAG_LEN {
        return Err(SinhaRSAError::DecryptionFail);
    }
    let wrapped = &raw[..size];
    let nonce = &raw[size..size + 16];
    let ciphertext = &raw[size + 16..raw.len() - TAG_LEN];
    let tag = &raw[raw.len() - TAG_LEN..];
    let session_key = rsa_decrypt_key(private, wrapped, WIRE);
    let bad = session_key.is_none() || session_key.as_ref().map(|k| k.len() != 32).unwrap_or(true);
    let session_key = if bad {
        let mut r = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut r);
        r
    } else {
        session_key.unwrap()
    };
    let mut ad = WIRE.to_vec();
    ad.extend_from_slice(wrapped);
    ad.extend_from_slice(nonce);
    let (payload, expected) = wrap(&session_key, nonce, &ad, ciphertext, true);
    if bad || !ct_eq(tag, &expected) {
        return Err(SinhaRSAError::DecryptionFail);
    }
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&payload[..4]);
    let length = u32::from_be_bytes(len_buf) as usize;
    let trailing_ok = payload.get(4 + length..).map(|t| t.iter().all(|&b| b == 0)).unwrap_or(false);
    if 4 + length > payload.len() || !trailing_ok || raw.len() != size + 16 + pk_payload_len(length, size) + TAG_LEN {
        return Err(SinhaRSAError::DecryptionFail);
    }
    Ok(payload[4..4 + length].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::keys::generate_keypair;

    #[test]
    fn hybrid_roundtrip() {
        let (public, private) = generate_keypair(1024, true).unwrap();
        let ct = encrypt_pk(b"hello via rsa", &public, 8).unwrap();
        let pt = decrypt_pk(&ct, &private).unwrap();
        assert_eq!(pt, b"hello via rsa");
    }

    #[test]
    fn hybrid_wrong_key_fails() {
        let (public, _private) = generate_keypair(1024, true).unwrap();
        let (_public2, private2) = generate_keypair(1024, true).unwrap();
        let ct = encrypt_pk(b"hello", &public, 8).unwrap();
        assert!(decrypt_pk(&ct, &private2).is_err());
    }
}
