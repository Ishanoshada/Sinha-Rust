//! RSA-OAEP using the Sinha sponge as hash (domain 11) and mask function (domain 12).
//! Direct port of `sinha/rsa/oaep.py`.

use num_bigint::BigUint;

use super::constants::{SinhaRSAError, D_LABEL, D_MASK, HLEN};
use super::keys::{PrivateKey, PublicKey};
use crate::core::xof;
use crate::encoding::codec::ct_eq;

pub fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

/// Big-endian encoding of `value`, left-padded with zeros to exactly `size` bytes.
pub fn biguint_to_bytes_fixed(value: &BigUint, size: usize) -> Vec<u8> {
    let raw = value.to_bytes_be();
    let mut out = vec![0u8; size.saturating_sub(raw.len())];
    out.extend_from_slice(&raw);
    out
}

/// EME-OAEP encode `message` into a `k`-byte block.
pub fn oaep_encode(message: &[u8], k: usize, label: &[u8]) -> Result<Vec<u8>, SinhaRSAError> {
    if message.len() > k.saturating_sub(2 * HLEN + 2) {
        return Err(SinhaRSAError::value("message too long for OAEP"));
    }
    let mut db = xof(label, HLEN, D_LABEL);
    db.extend(std::iter::repeat(0u8).take(k - message.len() - 2 * HLEN - 2));
    db.push(1);
    db.extend_from_slice(message);
    let mut seed = vec![0u8; HLEN];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let masked_db = xor_bytes(&db, &xof(&seed, db.len(), D_MASK));
    let masked_seed = xor_bytes(&seed, &xof(&masked_db, HLEN, D_MASK));
    let mut out = vec![0u8];
    out.extend_from_slice(&masked_seed);
    out.extend_from_slice(&masked_db);
    Ok(out)
}

/// Return the message, or `None`. All checks are folded into one flag (no early exit).
pub fn oaep_decode(block: &[u8], label: &[u8]) -> Option<Vec<u8>> {
    if block.is_empty() || block.len() < 1 + HLEN {
        return None;
    }
    let first = block[0];
    let masked_seed = &block[1..1 + HLEN];
    let masked_db = &block[1 + HLEN..];
    let seed = xor_bytes(masked_seed, &xof(masked_db, HLEN, D_MASK));
    let db = xor_bytes(masked_db, &xof(&seed, masked_db.len(), D_MASK));
    if db.len() < HLEN {
        return None;
    }
    let mut ok = (first == 0) && ct_eq(&db[..HLEN], &xof(label, HLEN, D_LABEL));
    let rest = &db[HLEN..];
    let mut index: usize = 0;
    let mut found = false;
    for (i, &byte) in rest.iter().enumerate() {
        let is_one = (byte == 1) && !found;
        if is_one {
            index = i;
        }
        found |= is_one;
        ok &= !(!found && byte != 0);
    }
    ok &= found;
    if ok {
        Some(rest[index + 1..].to_vec())
    } else {
        None
    }
}

/// Textbook RSA over an OAEP block (internal; used only to wrap a session key).
pub fn rsa_encrypt_key(public: &PublicKey, message: &[u8], label: &[u8]) -> Result<Vec<u8>, SinhaRSAError> {
    let block = oaep_encode(message, public.size, label)?;
    let value = BigUint::from_bytes_be(&block);
    let c = value.modpow(&public.e, &public.n);
    Ok(biguint_to_bytes_fixed(&c, public.size))
}

/// Inverse of [`rsa_encrypt_key`]; returns `None` on any failure.
pub fn rsa_decrypt_key(private: &PrivateKey, ciphertext: &[u8], label: &[u8]) -> Option<Vec<u8>> {
    let size = private.public.size;
    let value = BigUint::from_bytes_be(ciphertext);
    if ciphertext.len() != size || value >= private.public.n {
        return None;
    }
    let m = private.raw(&value).ok()?;
    oaep_decode(&biguint_to_bytes_fixed(&m, size), label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::keys::generate_keypair;

    #[test]
    fn oaep_roundtrip() {
        let (public, private) = generate_keypair(1024, true).unwrap();
        let msg = b"a session key of 32 bytes!!!!!!";
        let ct = rsa_encrypt_key(&public, msg, b"label").unwrap();
        let pt = rsa_decrypt_key(&private, &ct, b"label").unwrap();
        assert_eq!(pt, msg);
        assert!(rsa_decrypt_key(&private, &ct, b"wrong").is_none());
    }
}
