//! RSA key objects, key generation, and Sinhala-letter key import/export.
//! Direct port of `sinha/rsa/keys.py`.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::RngCore;

use super::bigint_ext::mod_inverse;
use super::constants::{SinhaRSAError, D_KEYCHK, E, HARD_MIN_BITS, MIN_BITS};
use super::primes::{gcd, gen_prime, is_prime};
use crate::cipher::aead::{wrap, CipherError};
use crate::cipher::{decrypt, encrypt, MIN_BITS as PASSWORD_MIN_BITS};
use crate::core::{xof, TAG_LEN};
use crate::encoding::codec::{ct_eq, from_letters, group, to_letters};
use crate::hashing::sinha_hash;
use crate::kdf::{estimate_entropy, MIN_LOGN};

/// RSA public key (n, e).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub n: BigUint,
    pub e: BigUint,
    pub size: usize,
}

impl PublicKey {
    pub fn new(n: BigUint, e: BigUint) -> Self {
        let size = ((n.bits() + 7) / 8) as usize;
        PublicKey { n, e, size }
    }

    pub fn bits(&self) -> u64 {
        self.n.bits()
    }
}

/// RSA private key with CRT parameters. Raw operations are blinded and fault-checked.
#[derive(Clone, Debug)]
pub struct PrivateKey {
    pub p: BigUint,
    pub q: BigUint,
    pub d: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
    pub public: PublicKey,
}

impl PrivateKey {
    pub fn new(p: BigUint, q: BigUint, e: BigUint) -> Self {
        let (p, q) = if p < q { (q, p) } else { (p, q) };
        let one = BigUint::one();
        let lam = (&p - &one) * (&q - &one) / gcd(&(&p - &one), &(&q - &one));
        let d = mod_inverse(&e, &lam);
        let dp = &d % (&p - &one);
        let dq = &d % (&q - &one);
        let qinv = mod_inverse(&q, &p);
        let n = &p * &q;
        PrivateKey {
            p,
            q,
            d,
            dp,
            dq,
            qinv,
            public: PublicKey::new(n, e),
        }
    }

    /// Compute c^d mod n via CRT, with base blinding and a Bellcore fault check.
    pub fn raw(&self, c: &BigUint) -> Result<BigUint, SinhaRSAError> {
        let n = &self.public.n;
        let e = &self.public.e;
        let r = loop {
            let mut buf = vec![0u8; self.public.size];
            rand::rngs::OsRng.fill_bytes(&mut buf);
            let r = BigUint::from_bytes_be(&buf) % n;
            if r > BigUint::one() && gcd(&r, n) == BigUint::one() {
                break r;
            }
        };
        let blinded = (c * r.modpow(e, n)) % n;
        let m1 = (&blinded % &self.p).modpow(&self.dp, &self.p);
        let m2 = (&blinded % &self.q).modpow(&self.dq, &self.q);
        // h = qinv * (m1 - m2) mod p; m1/m2 are both < p, so work in a
        // signed domain to allow m1 - m2 to go negative.
        let diff: num_bigint::BigInt =
            num_bigint::BigInt::from(m1.clone()) - num_bigint::BigInt::from(m2.clone());
        let p_signed = num_bigint::BigInt::from(self.p.clone());
        let h_signed = ((num_bigint::BigInt::from(self.qinv.clone()) * diff) % &p_signed + &p_signed) % &p_signed;
        let h = h_signed.to_biguint().expect("non-negative");
        let m = (&m2 + &h * &self.q) % n;
        if m.modpow(e, n) != blinded {
            return Err(SinhaRSAError::value("internal fault"));
        }
        let r_inv = mod_inverse(&r, n);
        Ok((&m * &r_inv) % n)
    }
}

/// Return `(PublicKey, PrivateKey)`. `bits` must be a multiple of 16.
pub fn generate_keypair(bits: u32, unsafe_small: bool) -> Result<(PublicKey, PrivateKey), SinhaRSAError> {
    if bits % 16 != 0 {
        return Err(SinhaRSAError::value("bits must be a multiple of 16"));
    }
    if bits < HARD_MIN_BITS || (bits < MIN_BITS && !unsafe_small) {
        return Err(SinhaRSAError::value(format!(
            "bits must be >= {} (unsafe_small=True allows >= {}, tests only)",
            MIN_BITS, HARD_MIN_BITS
        )));
    }
    let half = (bits / 2) as u64;
    let (p, q) = loop {
        let p = gen_prime(half);
        let q = gen_prime(half);
        if p != q {
            let diff = if p > q { &p - &q } else { &q - &p };
            if !(diff >> (half - 100) as usize).is_zero() {
                break (p, q);
            }
        }
    };
    let private = PrivateKey::new(p, q, BigUint::from(E));
    Ok((private.public.clone(), private))
}

fn i2b(value: &BigUint) -> Vec<u8> {
    let raw = if value.is_zero() {
        vec![0u8]
    } else {
        value.to_bytes_be()
    };
    let mut out = (raw.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&raw);
    out
}

fn pack(tag: &[u8], ints: &[&BigUint]) -> Vec<u8> {
    let mut body = tag.to_vec();
    for i in ints {
        body.extend_from_slice(&i2b(i));
    }
    let mut raw = (body.len() as u32).to_be_bytes().to_vec();
    raw.extend_from_slice(&body);
    raw.extend_from_slice(&xof(&body, 4, D_KEYCHK));
    let pad = (3 - raw.len() % 3) % 3;
    raw.extend(std::iter::repeat(0u8).take(pad));
    raw
}

fn key_format_error() -> SinhaRSAError {
    SinhaRSAError::value("Key එක වැරදියි (format/checksum)")
}

fn unpack(raw: &[u8], tag: &[u8]) -> Result<Vec<BigUint>, SinhaRSAError> {
    (|| -> Option<Vec<BigUint>> {
        if raw.len() < 4 {
            return None;
        }
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&raw[..4]);
        let length = u32::from_be_bytes(len_buf) as usize;
        let body = raw.get(4..4 + length)?;
        let check = raw.get(4 + length..8 + length)?;
        if check.len() != 4 {
            return None;
        }
        let trailing = raw.get(8 + length..)?;
        if trailing.iter().any(|&b| b != 0) {
            return None;
        }
        if !ct_eq(check, &xof(body, 4, D_KEYCHK)) || !body.starts_with(tag) {
            return None;
        }
        let mut ints = Vec::new();
        let mut i = tag.len();
        while i < body.len() {
            if i + 2 > body.len() {
                return None;
            }
            let mut size_buf = [0u8; 2];
            size_buf.copy_from_slice(&body[i..i + 2]);
            let size = u16::from_be_bytes(size_buf) as usize;
            let int_bytes = body.get(i + 2..i + 2 + size)?;
            ints.push(BigUint::from_bytes_be(int_bytes));
            i += 2 + size;
        }
        Some(ints)
    })()
    .ok_or_else(key_format_error)
}

/// Encode a public key as grouped Sinhala letters.
pub fn export_public(public: &PublicKey, group_size: usize) -> String {
    let raw = pack(b"SPUB1", &[&public.n, &public.e]);
    group(&to_letters(&raw).expect("multiple of 3 by construction"), group_size)
}

/// Parse a public key produced by [`export_public`].
pub fn import_public(text: &str) -> Result<PublicKey, SinhaRSAError> {
    let raw = from_letters(text).map_err(|_| SinhaRSAError::value("Public key එක වැරදියි"))?;
    let ints = unpack(&raw, b"SPUB1")?;
    if ints.len() != 2 {
        return Err(SinhaRSAError::value("Public key එක වැරදියි"));
    }
    let (n, e) = (ints[0].clone(), ints[1].clone());
    let bits = n.bits();
    let is_even = (&n % 2u32).is_zero();
    if e != BigUint::from(E) || bits % 16 != 0 || bits < HARD_MIN_BITS as u64 || is_even {
        return Err(SinhaRSAError::value("Public key එක වැරදියි"));
    }
    Ok(PublicKey::new(n, e))
}

// -- private key sealing ----------------------------------------------------

pub const SEAL_TAG: &[u8] = b"SKS1";
pub const SCRYPT_LOGN: u8 = 17;
pub const SCRYPT_MIN_LOGN: u8 = 15;
pub const SCRYPT_MAX_LOGN: u8 = 22;
const SCRYPT_R: u32 = 8;

fn scrypt_key(password: &str, salt: &[u8], log_n: u8) -> Vec<u8> {
    let params = scrypt::Params::new(log_n, SCRYPT_R, 1, 32).expect("valid scrypt params");
    let mut out = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out).expect("scrypt derivation");
    out.to_vec()
}

fn check_scrypt_logn(log_n: u8) -> Result<(), SinhaRSAError> {
    if !(SCRYPT_MIN_LOGN..=SCRYPT_MAX_LOGN).contains(&log_n) {
        return Err(SinhaRSAError::value(format!(
            "scrypt logn must be {}..{}",
            SCRYPT_MIN_LOGN, SCRYPT_MAX_LOGN
        )));
    }
    Ok(())
}

fn seal_scrypt(mut raw: Vec<u8>, password: &str, log_n: u8, allow_weak: bool) -> Result<Vec<u8>, SinhaRSAError> {
    check_scrypt_logn(log_n)?;
    if !allow_weak {
        let bits = estimate_entropy(password);
        if bits < PASSWORD_MIN_BITS {
            return Err(SinhaRSAError::value(format!(
                "Password එක දුර්වලයි (≈{:.0} bits < {}). generate_passphrase() භාවිතා කරන්න.",
                bits, PASSWORD_MIN_BITS as i64
            )));
        }
    }
    let mut head = SEAL_TAG.to_vec();
    head.push(log_n);
    let mut salt = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let mut nonce = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let pad = ((3i64 - ((head.len() + 32 + raw.len() + TAG_LEN) % 3) as i64).rem_euclid(3)) as usize;
    raw.extend(std::iter::repeat(0u8).take(pad));
    let mut ad = head.clone();
    ad.extend_from_slice(&salt);
    ad.extend_from_slice(&nonce);
    let (ciphertext, tag) = wrap(&scrypt_key(password, &salt, log_n), &nonce, &ad, &raw, false);
    let mut out = head;
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn unseal_scrypt(blob: &[u8], password: &str) -> Result<Vec<u8>, SinhaRSAError> {
    if blob.len() < 5 + 32 + TAG_LEN + 3 {
        return Err(SinhaRSAError::value("Private key එක වැරදියි"));
    }
    let head = &blob[..5];
    let salt = &blob[5..21];
    let nonce = &blob[21..37];
    let ciphertext = &blob[37..blob.len() - TAG_LEN];
    let tag = &blob[blob.len() - TAG_LEN..];
    let log_n = head[4];
    check_scrypt_logn(log_n)?;
    let mut ad = head.to_vec();
    ad.extend_from_slice(salt);
    ad.extend_from_slice(nonce);
    let (plain, expected) = wrap(&scrypt_key(password, salt, log_n), nonce, &ad, ciphertext, true);
    if !ct_eq(tag, &expected) {
        return Err(SinhaRSAError::value(
            "Decryption fail - password වැරදියි හෝ key file වෙනස් කර ඇත",
        ));
    }
    Ok(plain)
}

pub enum Kdf {
    Auto,
    Scrypt,
    Sinha,
}

fn resolve_kdf(kdf: &Kdf) -> Kdf {
    match kdf {
        Kdf::Auto => Kdf::Scrypt,
        Kdf::Scrypt => Kdf::Scrypt,
        Kdf::Sinha => Kdf::Sinha,
    }
}

/// Options for [`export_private`]; mirrors the Python function's keyword arguments.
pub struct ExportPrivateOptions {
    pub group: usize,
    pub kdf: Kdf,
    pub scrypt_logn: u8,
    pub logn: u32,
    pub passes: u32,
    pub allow_weak: bool,
    pub unsafe_low_cost: bool,
}

impl Default for ExportPrivateOptions {
    fn default() -> Self {
        ExportPrivateOptions {
            group: 8,
            kdf: Kdf::Auto,
            scrypt_logn: SCRYPT_LOGN,
            logn: MIN_LOGN,
            passes: 1,
            allow_weak: false,
            unsafe_low_cost: false,
        }
    }
}

/// Encode a private key; with `password` it is sealed.
pub fn export_private(
    private: &PrivateKey,
    password: Option<&str>,
    opts: &ExportPrivateOptions,
) -> Result<String, SinhaRSAError> {
    let raw = pack(b"SPRV1", &[&private.p, &private.q]);
    let password = match password {
        None => return Ok(group(&to_letters(&raw).expect("multiple of 3"), opts.group)),
        Some(p) => p,
    };
    match resolve_kdf(&opts.kdf) {
        Kdf::Scrypt => {
            let sealed = seal_scrypt(raw, password, opts.scrypt_logn, opts.allow_weak)?;
            Ok(group(&to_letters(&sealed).expect("multiple of 3"), opts.group))
        }
        _ => encrypt(
            &raw,
            Some(password),
            None,
            opts.logn,
            opts.passes,
            opts.group,
            opts.allow_weak,
            opts.unsafe_low_cost,
        )
        .map_err(|e| SinhaRSAError::value(e.to_string())),
    }
}

/// Parse a private key produced by [`export_private`].
pub fn import_private(
    text: &str,
    password: Option<&str>,
    kdf: &Kdf,
    logn: u32,
    passes: u32,
    unsafe_low_cost: bool,
) -> Result<PrivateKey, SinhaRSAError> {
    let blob = from_letters(text).map_err(|_| SinhaRSAError::value("Private key එක වැරදියි"))?;
    let sealed = blob.len() >= 4 && &blob[..4] == SEAL_TAG;
    let raw = match password {
        None => {
            if sealed {
                return Err(SinhaRSAError::value(
                    "Private key එක password-protected (password දෙන්න)",
                ));
            }
            blob
        }
        Some(pw) => match kdf {
            Kdf::Scrypt => unseal_scrypt(&blob, pw)?,
            Kdf::Auto if sealed => unseal_scrypt(&blob, pw)?,
            Kdf::Auto => {
                if unpack(&blob, b"SPRV1").is_err() {
                    return Err(SinhaRSAError::value(
                        "scrypt-sealed key එකක් නොවේ (header වැරදියි / file වෙනස් වී ඇත). Sinha ROMix වලින් seal කළ key එකක් නම් kdf='sinha' (--kdf sinha) සහ එම logn/passes දෙන්න.",
                    ));
                }
                return Err(SinhaRSAError::value(
                    "Key file එක password-protected නොවේ (-p ඉවත් කරන්න)",
                ));
            }
            Kdf::Sinha => decrypt(text, Some(pw), None, logn, passes, unsafe_low_cost)
                .map_err(|e: CipherError| SinhaRSAError::value(e.to_string()))?,
        },
    };
    let ints = unpack(&raw, b"SPRV1")?;
    if ints.len() != 2 {
        return Err(SinhaRSAError::value("Private key එක වැරදියි"));
    }
    let (p, q) = (ints[0].clone(), ints[1].clone());
    let bits = (&p * &q).bits();
    let e = BigUint::from(E);
    let ok = p != q
        && bits % 16 == 0
        && bits >= HARD_MIN_BITS as u64
        && gcd(&(&p - BigUint::one()), &e) == BigUint::one()
        && gcd(&(&q - BigUint::one()), &e) == BigUint::one()
        && is_prime(&p, 8)
        && is_prime(&q, 8);
    if !ok {
        return Err(SinhaRSAError::value("Private key එක වැරදියි"));
    }
    Ok(PrivateKey::new(p, q, e))
}

/// Short Sinhala fingerprint of a public key; compare out-of-band to authenticate it.
pub fn key_fingerprint(public: &PublicKey, letters: usize, group_size: usize) -> String {
    let raw = pack(b"SPUB1", &[&public.n, &public.e]);
    group(&sinha_hash(raw.as_slice(), letters, 0, true), group_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip_small() {
        let (public, private) = generate_keypair(1024, true).unwrap();
        assert_eq!(public.bits() % 16, 0);
        let c = BigUint::from(42u32);
        let enc = c.modpow(&public.e, &public.n);
        let dec = private.raw(&enc).unwrap();
        assert_eq!(dec, c);
    }

    #[test]
    fn export_import_public() {
        let (public, _private) = generate_keypair(1024, true).unwrap();
        let text = export_public(&public, 8);
        let parsed = import_public(&text).unwrap();
        assert_eq!(parsed.n, public.n);
        assert_eq!(parsed.e, public.e);
    }

    #[test]
    fn export_import_private_unsealed() {
        let (_public, private) = generate_keypair(1024, true).unwrap();
        let text = export_private(&private, None, &ExportPrivateOptions::default()).unwrap();
        let parsed = import_private(&text, None, &Kdf::Auto, MIN_LOGN, 1, false).unwrap();
        assert_eq!(parsed.p, private.p);
        assert_eq!(parsed.q, private.q);
    }

    #[test]
    fn export_import_private_sealed_scrypt() {
        let (_public, private) = generate_keypair(1024, true).unwrap();
        let opts = ExportPrivateOptions {
            scrypt_logn: SCRYPT_MIN_LOGN,
            allow_weak: true,
            ..Default::default()
        };
        let text = export_private(&private, Some("weak"), &opts).unwrap();
        let parsed = import_private(&text, Some("weak"), &Kdf::Auto, MIN_LOGN, 1, false).unwrap();
        assert_eq!(parsed.p, private.p);
        assert_eq!(parsed.q, private.q);
        assert!(import_private(&text, Some("wrong"), &Kdf::Auto, MIN_LOGN, 1, false).is_err());
    }
}
