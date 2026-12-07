//! RSA-PSS signatures using the Sinha sponge (hash dom 13, H dom 14, mask dom 12).
//! Direct port of `sinha/rsa/pss.py`.

use num_bigint::BigUint;
use rand::RngCore;

use super::constants::{D_MASK, D_MSG, D_PSS, HLEN, SALT_LEN};
use super::keys::{PrivateKey, PublicKey};
use super::oaep::{biguint_to_bytes_fixed, xor_bytes};
use crate::core::text::AsSinhaBytes;
use crate::core::xof;
use crate::encoding::codec::{ct_eq, from_letters, group, to_letters};

fn message_hash(message: impl AsSinhaBytes) -> Vec<u8> {
    // Matches Python: str -> utf-8 encode (no NFC normalization); bytes -> as-is.
    let bytes = message.to_sinha_bytes(false);
    xof(&bytes, HLEN, D_MSG)
}

/// Sign `message` (text or bytes); returns the signature as Sinhala letters.
pub fn sign(message: impl AsSinhaBytes, private: &PrivateKey, group_size: usize) -> String {
    let public = &private.public;
    let em_len = public.size;
    let mut salt = vec![0u8; SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let mut h_input = vec![0u8; 8];
    h_input.extend_from_slice(&message_hash(message));
    h_input.extend_from_slice(&salt);
    let h = xof(&h_input, HLEN, D_PSS);
    let mut db = vec![0u8; em_len - SALT_LEN - HLEN - 2];
    db.push(1);
    db.extend_from_slice(&salt);
    let mut masked = xor_bytes(&db, &xof(&h, db.len(), D_MASK));
    masked[0] &= 0x7F;
    let mut block = masked;
    block.extend_from_slice(&h);
    block.push(0xBC);
    let value = BigUint::from_bytes_be(&block);
    let sig = private.raw(&value).expect("signing should not fault");
    let mut sig_bytes = biguint_to_bytes_fixed(&sig, public.size);
    let pad = (3 - sig_bytes.len() % 3) % 3;
    sig_bytes.extend(std::iter::repeat(0u8).take(pad));
    group(&to_letters(&sig_bytes).expect("multiple of 3"), group_size)
}

/// Return true / false; never raises on malformed input.
pub fn verify(message: impl AsSinhaBytes, signature: &str, public: &PublicKey) -> bool {
    (|| -> Option<bool> {
        let raw = from_letters(signature).ok()?;
        let k = public.size;
        let padded_len = k + ((3 - k % 3) % 3);
        if raw.len() != padded_len || raw.get(k..)?.iter().any(|&b| b != 0) {
            return Some(false);
        }
        let value = BigUint::from_bytes_be(&raw[..k]);
        if value >= public.n {
            return Some(false);
        }
        let block_value = value.modpow(&public.e, &public.n);
        let block = biguint_to_bytes_fixed(&block_value, k);
        if block.last() != Some(&0xBC) || block[0] & 0x80 != 0 {
            return Some(false);
        }
        let masked = &block[..k - HLEN - 1];
        let h = &block[k - HLEN - 1..block.len() - 1];
        let mut db = xor_bytes(masked, &xof(h, masked.len(), D_MASK));
        db[0] &= 0x7F;
        let zeros = k - SALT_LEN - HLEN - 2;
        if db[..zeros].iter().any(|&b| b != 0) || db[zeros] != 1 {
            return Some(false);
        }
        let salt = &db[zeros + 1..];
        let mut h_input = vec![0u8; 8];
        h_input.extend_from_slice(&message_hash(message));
        h_input.extend_from_slice(salt);
        Some(ct_eq(h, &xof(&h_input, HLEN, D_PSS)))
    })()
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::keys::generate_keypair;

    #[test]
    fn sign_verify_roundtrip() {
        let (public, private) = generate_keypair(1024, true).unwrap();
        let sig = sign("hello world", &private, 8);
        assert!(verify("hello world", &sig, &public));
        assert!(!verify("hello world!", &sig, &public));
    }
}
