//! Segment codec and strict JSON helpers.
//! Direct port of `sinha/jwt/codec.py`.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use super::errors::JwtError;
use super::json::{self, Json, JsonObject};
use crate::encoding::codec::ALPHABET;

pub const ENCODINGS: [&str; 2] = ["sinhala", "b64"];

const STD64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn std_to_sinhala(c: char) -> Option<char> {
    STD64.chars().position(|s| s == c).map(|i| ALPHABET[i])
}

fn sinhala_to_std(c: char) -> Option<char> {
    ALPHABET.iter().position(|&s| s == c).map(|i| STD64.chars().nth(i).unwrap())
}

fn bytes_to_letters(data: &[u8]) -> String {
    let encoded = STANDARD.encode(data);
    encoded.chars().map(|c| std_to_sinhala(c).unwrap_or(c)).collect()
}

fn letters_to_bytes(text: &str) -> Result<Vec<u8>, JwtError> {
    if text.chars().count() % 4 != 0 {
        return Err(JwtError::Decode("invalid Sinhala segment length".to_string()));
    }
    let mut translated = String::with_capacity(text.chars().count());
    for c in text.chars() {
        match sinhala_to_std(c) {
            Some(s) => translated.push(s),
            None => return Err(JwtError::Decode("invalid Sinhala segment".to_string())),
        }
    }
    STANDARD
        .decode(translated.as_bytes())
        .map_err(|_| JwtError::Decode("invalid Sinhala segment".to_string()))
}

fn is_b64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

pub fn check_encoding(name: &str) -> Result<&str, JwtError> {
    if ENCODINGS.contains(&name) {
        Ok(name)
    } else {
        Err(JwtError::Generic(format!(
            "encoding must be one of {:?}, got {:?}",
            ENCODINGS, name
        )))
    }
}

/// Infer the wire encoding from the first character of a token.
pub fn detect_encoding(token: &str) -> Result<&'static str, JwtError> {
    let first = token.chars().next().ok_or_else(|| JwtError::Decode("empty token".to_string()))?;
    if ALPHABET.contains(&first) {
        return Ok("sinhala");
    }
    if is_b64_char(first) {
        return Ok("b64");
    }
    Err(JwtError::Decode("token does not start with a Sinha or base64url character".to_string()))
}

fn b64e(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Encode one segment. `exact` requires `len(data) % 3 == 0`.
pub fn seg_encode(data: &[u8], encoding: &str, exact: bool) -> Result<String, JwtError> {
    if encoding == "b64" {
        return Ok(b64e(data));
    }
    if exact {
        if data.len() % 3 != 0 {
            return Err(JwtError::Generic("exact segment length must be a multiple of 3".to_string()));
        }
        return Ok(bytes_to_letters(data));
    }
    let pad = (3 - (1 + data.len()) % 3) % 3;
    let mut buf = vec![pad as u8];
    buf.extend_from_slice(data);
    buf.extend(std::iter::repeat(0u8).take(pad));
    Ok(bytes_to_letters(&buf))
}

/// Strictly decode one segment; returns a [`JwtError::Decode`] on anything odd.
pub fn seg_decode(segment: &str, encoding: &str, exact: bool) -> Result<Vec<u8>, JwtError> {
    if encoding == "b64" {
        if !segment.chars().all(is_b64_char) || segment.len() % 4 == 1 {
            return Err(JwtError::Decode("invalid base64url segment".to_string()));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(segment.as_bytes())
            .map_err(|_| JwtError::Decode("invalid base64url segment".to_string()))?;
        if b64e(&raw) != segment {
            return Err(JwtError::Decode("non-canonical base64url segment".to_string()));
        }
        return Ok(raw);
    }
    if segment.is_empty() {
        return Err(JwtError::Decode("empty Sinhala segment".to_string()));
    }
    let raw = letters_to_bytes(segment)?;
    if exact {
        return Ok(raw);
    }
    if raw.is_empty() {
        return Err(JwtError::Decode("invalid Sinhala segment padding".to_string()));
    }
    let pad = raw[0] as usize;
    if pad > 2 || raw.len() < 1 + pad || (pad > 0 && raw[raw.len() - pad..].iter().any(|&b| b != 0)) {
        return Err(JwtError::Decode("invalid Sinhala segment padding".to_string()));
    }
    Ok(raw[1..raw.len() - pad].to_vec())
}

/// Compact, UTF-8, NaN-free JSON.
pub fn json_dumps(obj: &Json) -> Result<Vec<u8>, JwtError> {
    json::dumps(obj)
        .map(|s| s.into_bytes())
        .map_err(|e| JwtError::Generic(format!("claims are not JSON serialisable: {}", e)))
}

/// Parse a JSON *object*, rejecting duplicate keys, NaN/Infinity, non-UTF-8.
pub fn json_loads_object(raw: &[u8], what: &str) -> Result<JsonObject, JwtError> {
    let text = std::str::from_utf8(raw).map_err(|e| JwtError::Decode(format!("{} is not valid JSON: {}", what, e)))?;
    let value = json::loads(text).map_err(|e| JwtError::Decode(format!("{} is not valid JSON: {}", what, e)))?;
    match value {
        Json::Object(obj) => Ok(obj),
        _ => Err(JwtError::Decode(format!("{} must be a JSON object", what))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seg_roundtrip_sinhala() {
        let data = b"hello world!";
        let seg = seg_encode(data, "sinhala", false).unwrap();
        assert_eq!(seg_decode(&seg, "sinhala", false).unwrap(), data);
    }

    #[test]
    fn seg_roundtrip_b64() {
        let data = b"hello world!";
        let seg = seg_encode(data, "b64", false).unwrap();
        assert_eq!(seg_decode(&seg, "b64", false).unwrap(), data);
    }

    #[test]
    fn detect() {
        assert_eq!(detect_encoding("abc123").unwrap(), "b64");
        assert!(detect_encoding("").is_err());
    }
}
