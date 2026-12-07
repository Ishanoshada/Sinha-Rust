//! Helper mirroring `sinha.core.sponge._bytes`: text is NFC-normalized and
//! UTF-8 encoded; raw bytes pass through untouched regardless of `normalize`.

use unicode_normalization::UnicodeNormalization;

/// Anything that can be turned into the bytes Sinha hashes/encrypts: either
/// text (optionally NFC-normalized) or raw bytes (passed through as-is).
pub trait AsSinhaBytes {
    fn to_sinha_bytes(&self, normalize: bool) -> Vec<u8>;
}

impl AsSinhaBytes for str {
    fn to_sinha_bytes(&self, normalize: bool) -> Vec<u8> {
        if normalize {
            self.nfc().collect::<String>().into_bytes()
        } else {
            self.as_bytes().to_vec()
        }
    }
}

impl AsSinhaBytes for String {
    fn to_sinha_bytes(&self, normalize: bool) -> Vec<u8> {
        self.as_str().to_sinha_bytes(normalize)
    }
}

impl AsSinhaBytes for [u8] {
    fn to_sinha_bytes(&self, _normalize: bool) -> Vec<u8> {
        self.to_vec()
    }
}

impl AsSinhaBytes for Vec<u8> {
    fn to_sinha_bytes(&self, _normalize: bool) -> Vec<u8> {
        self.clone()
    }
}

impl<'a, T: AsSinhaBytes + ?Sized> AsSinhaBytes for &'a T {
    fn to_sinha_bytes(&self, normalize: bool) -> Vec<u8> {
        (**self).to_sinha_bytes(normalize)
    }
}

/// Normalize a `&str` to NFC without allocating a trait object (used by a
/// few call sites that always deal in text, e.g. PSS/OAEP message hashing).
pub fn nfc(s: &str) -> String {
    s.nfc().collect()
}
