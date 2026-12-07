//! Key objects and key rings (rotation) for Sinhala-JWT.
//! Direct port of `sinha/jwt/keys.py`.

use rand::RngCore;
use std::collections::HashSet;
use std::sync::Mutex;

use super::errors::JwtError;
use super::json::JsonObject;
use crate::core::xof;
use crate::encoding::codec::{ct_eq, group, parse_key, to_letters};
use crate::hashing::sinha_hash;
use crate::kdf::{derive_key, MIN_LOGN};

pub const DOM_JWT_MAC: u8 = 16;
pub const DOM_JWT_ENC: u8 = 17;
pub const DOM_JWT_EXPAND: u8 = 18;
pub const DOM_JWT_KID: u8 = 19;
pub const DOM_JWT_DERIVE: u8 = 20;
pub const MIN_RAW_KEY: usize = 32;

/// One master secret plus an optional public key id (`kid`).
#[derive(Clone, Debug)]
pub struct SinhaKey {
    master: [u8; 32],
    pub kid: Option<String>,
}

fn check_entropy(data: &[u8]) -> Result<(), JwtError> {
    let distinct: HashSet<u8> = data.iter().copied().collect();
    if distinct.len() < 8 {
        return Err(JwtError::InvalidKey("key material has far too little entropy".to_string()));
    }
    Ok(())
}

fn check_kid(kid: &Option<String>) -> Result<(), JwtError> {
    if let Some(k) = kid {
        if k.is_empty() || k.contains('.') || k.chars().count() > 64 {
            return Err(JwtError::InvalidKey(
                "kid must be a non-empty string without '.', max 64 chars".to_string(),
            ));
        }
    }
    Ok(())
}

impl SinhaKey {
    pub fn new(master: &[u8], kid: Option<String>) -> Result<Self, JwtError> {
        if master.len() != 32 {
            return Err(JwtError::InvalidKey("master secret must be exactly 32 bytes".to_string()));
        }
        check_kid(&kid)?;
        check_entropy(master)?;
        let mut m = [0u8; 32];
        m.copy_from_slice(master);
        Ok(SinhaKey { master: m, kid })
    }

    /// Fresh random 256-bit key.
    pub fn generate(kid: Option<String>) -> Self {
        let mut master = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut master);
        // Freshly generated 32 random bytes will essentially always clear the
        // entropy floor; `new` is still used so the invariant is enforced.
        SinhaKey::new(&master, kid).expect("OS-random key passes entropy check")
    }

    /// Parse a 44-letter Sinhala key produced by `sinha::encoding::generate_key`.
    pub fn from_sinha_key(text: &str, kid: Option<String>) -> Result<Self, JwtError> {
        let raw = parse_key(text).map_err(|e| JwtError::InvalidKey(e.to_string()))?;
        SinhaKey::new(&raw, kid)
    }

    /// Use >= 32 bytes of high-entropy material (expanded to 32 via the sponge).
    pub fn from_bytes(raw: &[u8], kid: Option<String>) -> Result<Self, JwtError> {
        if raw.len() < MIN_RAW_KEY {
            return Err(JwtError::InvalidKey(format!(
                "raw key material must be at least {} bytes",
                MIN_RAW_KEY
            )));
        }
        check_entropy(raw)?;
        let expanded = if raw.len() == 32 {
            raw.to_vec()
        } else {
            xof(raw, 32, DOM_JWT_EXPAND)
        };
        SinhaKey::new(&expanded, kid)
    }

    /// Derive a key from a password with Sinha's memory-hard ROMix KDF.
    pub fn from_password(
        password: &str,
        salt: &[u8],
        logn: u32,
        passes: u32,
        kid: Option<String>,
        unsafe_low_cost: bool,
    ) -> Result<Self, JwtError> {
        if salt.len() < 16 {
            return Err(JwtError::InvalidKey("salt must be at least 16 bytes".to_string()));
        }
        let floor = if unsafe_low_cost { 8 } else { MIN_LOGN };
        if logn < floor {
            return Err(JwtError::InvalidKey(format!(
                "KDF cost logn={} is below the safe minimum {} (unsafe_low_cost=True is for tests only)",
                logn, MIN_LOGN
            )));
        }
        let derived = derive_key(password.as_bytes(), salt, logn, passes);
        SinhaKey::new(&derived, kid)
    }

    /// Application-bound sub-key (e.g. `key.derive("billing-api", None)`).
    pub fn derive(&self, context: &[u8], kid: Option<String>) -> Result<Self, JwtError> {
        if context.is_empty() {
            return Err(JwtError::InvalidKey("context must not be empty".to_string()));
        }
        let mut input = (context.len() as u32).to_be_bytes().to_vec();
        input.extend_from_slice(context);
        input.extend_from_slice(&self.master);
        let derived = xof(&input, 32, DOM_JWT_DERIVE);
        SinhaKey::new(&derived, kid)
    }

    pub fn mac_key(&self) -> Vec<u8> {
        xof(&self.master, 32, DOM_JWT_MAC)
    }

    /// Keyed sponge-MAC state with `label` already absorbed.
    pub fn mac_prefix(&self, label: &[u8]) -> crate::hashing::SinhaHash {
        let mac_key = self.mac_key();
        let mut prefix = (mac_key.len() as u32).to_be_bytes().to_vec();
        prefix.extend_from_slice(&mac_key);
        let mut base = crate::hashing::SinhaHash::from_data(prefix, crate::hashing::DOM_MAC, false);
        base.update_bytes(label);
        base
    }

    pub fn enc_key(&self) -> Vec<u8> {
        xof(&self.master, 32, DOM_JWT_ENC)
    }

    /// Public, non-reversible 8-letter id (safe to show/log).
    pub fn fingerprint(&self) -> String {
        sinha_hash(xof(&self.master, 16, DOM_JWT_KID).as_slice(), 8, 0, true)
    }

    pub fn key_id(&self) -> String {
        self.kid.clone().unwrap_or_else(|| self.fingerprint())
    }

    /// Export as the standard 44-letter Sinhala key text (SECRET!).
    pub fn to_sinha_key(&self, group_size: usize) -> String {
        let mut payload = self.master.to_vec();
        payload.extend_from_slice(&xof(&self.master, 1, 4));
        group(&to_letters(&payload).expect("33 bytes is a multiple of 3"), group_size)
    }
}

impl PartialEq for SinhaKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.master, &other.master)
    }
}
impl Eq for SinhaKey {}

/// A set of keys addressed by `kid` with one *primary* signing key.
pub struct KeyRing {
    inner: Mutex<KeyRingInner>,
}

struct KeyRingInner {
    keys: Vec<(String, SinhaKey)>,
    primary: Option<String>,
}

impl KeyRing {
    pub fn new() -> Self {
        KeyRing {
            inner: Mutex::new(KeyRingInner {
                keys: Vec::new(),
                primary: None,
            }),
        }
    }

    pub fn add(&self, key: SinhaKey, primary: bool) -> Result<String, JwtError> {
        let kid = key.key_id();
        let mut inner = self.inner.lock().unwrap();
        if let Some((_, existing)) = inner.keys.iter().find(|(k, _)| *k == kid) {
            if *existing != key {
                return Err(JwtError::InvalidKey(format!("a different key already uses kid '{}'", kid)));
            }
        } else {
            inner.keys.push((kid.clone(), key));
        }
        if primary || inner.primary.is_none() {
            inner.primary = Some(kid.clone());
        }
        Ok(kid)
    }

    pub fn remove(&self, kid: &str) -> Result<(), JwtError> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.keys.iter().any(|(k, _)| k == kid) {
            return Err(JwtError::Generic(format!("key id not found: {}", kid)));
        }
        if inner.primary.as_deref() == Some(kid) && inner.keys.len() > 1 {
            return Err(JwtError::InvalidKey("cannot remove the primary key; set another primary first".to_string()));
        }
        inner.keys.retain(|(k, _)| k != kid);
        if inner.keys.is_empty() {
            inner.primary = None;
        }
        Ok(())
    }

    pub fn set_primary(&self, kid: &str) -> Result<(), JwtError> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.keys.iter().any(|(k, _)| k == kid) {
            return Err(JwtError::Generic(format!("key id not found: {}", kid)));
        }
        inner.primary = Some(kid.to_string());
        Ok(())
    }

    pub fn primary(&self) -> Result<SinhaKey, JwtError> {
        let inner = self.inner.lock().unwrap();
        let kid = inner.primary.as_ref().ok_or_else(|| JwtError::InvalidKey("key ring is empty".to_string()))?;
        Ok(inner.keys.iter().find(|(k, _)| k == kid).unwrap().1.clone())
    }

    pub fn get(&self, kid: &str) -> Option<SinhaKey> {
        let inner = self.inner.lock().unwrap();
        inner.keys.iter().find(|(k, _)| k == kid).map(|(_, v)| v.clone())
    }

    pub fn all(&self) -> Vec<SinhaKey> {
        let inner = self.inner.lock().unwrap();
        let mut ordered = Vec::with_capacity(inner.keys.len());
        if let Some(primary) = &inner.primary {
            if let Some((_, k)) = inner.keys.iter().find(|(kid, _)| kid == primary) {
                ordered.push(k.clone());
            }
        }
        for (kid, k) in &inner.keys {
            if Some(kid) != inner.primary.as_ref() {
                ordered.push(k.clone());
            }
        }
        ordered
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, kid: &str) -> bool {
        self.inner.lock().unwrap().keys.iter().any(|(k, _)| k == kid)
    }
}

impl Default for KeyRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Mirrors the Python `KeyLike` union: a key, a ring, Sinhala-letter text,
/// raw bytes, or a callback that resolves a key from the parsed header.
pub enum KeyLike<'a> {
    Key(&'a SinhaKey),
    Ring(&'a KeyRing),
    Text(&'a str),
    Bytes(&'a [u8]),
    Callback(&'a dyn Fn(&JsonObject) -> Result<SinhaKey, JwtError>),
}

impl<'a> From<&'a SinhaKey> for KeyLike<'a> {
    fn from(k: &'a SinhaKey) -> Self {
        KeyLike::Key(k)
    }
}
impl<'a> From<&'a KeyRing> for KeyLike<'a> {
    fn from(r: &'a KeyRing) -> Self {
        KeyLike::Ring(r)
    }
}

/// Turn a user-supplied key into one [`SinhaKey`] (signing/encrypting).
pub fn coerce_key(key: &KeyLike) -> Result<SinhaKey, JwtError> {
    match key {
        KeyLike::Key(k) => Ok((*k).clone()),
        KeyLike::Ring(r) => r.primary(),
        KeyLike::Text(t) => SinhaKey::from_sinha_key(t, None),
        KeyLike::Bytes(b) => SinhaKey::from_bytes(b, None),
        KeyLike::Callback(_) => Err(JwtError::InvalidKey(
            "a key-resolving callback requires a header; use resolve_keys".to_string(),
        )),
    }
}

/// Candidate verification keys for a parsed header (kid-aware).
pub fn resolve_keys(key: &KeyLike, header: &JsonObject) -> Result<Vec<SinhaKey>, JwtError> {
    match key {
        KeyLike::Callback(f) => Ok(vec![f(header)?]),
        KeyLike::Ring(ring) => {
            if let Some(kid_value) = header.get("kid") {
                if let Some(kid) = kid_value.as_str() {
                    return ring
                        .get(kid)
                        .map(|k| vec![k])
                        .ok_or_else(|| JwtError::UnknownKeyId("token key id is not trusted".to_string()));
                }
                return Err(JwtError::UnknownKeyId("token key id is not trusted".to_string()));
            }
            Ok(ring.all())
        }
        other => Ok(vec![coerce_key(other)?]),
    }
}

/// Alias for `SinhaKey::generate`.
pub fn generate_key(kid: Option<String>) -> SinhaKey {
    SinhaKey::generate(kid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_fingerprint() {
        let k = SinhaKey::generate(None);
        assert_eq!(k.fingerprint().chars().count(), 8);
        assert_eq!(k.key_id(), k.fingerprint());
    }

    #[test]
    fn keyring_rotation() {
        let ring = KeyRing::new();
        let k1 = SinhaKey::generate(Some("k1".to_string()));
        let k2 = SinhaKey::generate(Some("k2".to_string()));
        ring.add(k1.clone(), true).unwrap();
        ring.add(k2.clone(), false).unwrap();
        assert_eq!(ring.primary().unwrap(), k1);
        ring.set_primary("k2").unwrap();
        assert_eq!(ring.primary().unwrap(), k2);
        assert!(ring.remove("k2").is_err()); // can't remove primary while >1 key
        ring.set_primary("k1").unwrap();
        ring.remove("k2").unwrap();
        assert_eq!(ring.len(), 1);
    }

    #[test]
    fn sinha_key_text_roundtrip() {
        let k = SinhaKey::generate(None);
        let text = k.to_sinha_key(11);
        let k2 = SinhaKey::from_sinha_key(&text, None).unwrap();
        assert_eq!(k, k2);
    }
}
