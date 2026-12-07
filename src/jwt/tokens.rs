//! Sinhala-JWT core: signed (SJWT), encrypted (SJWE) and nested tokens.
//! Direct port of `sinha/jwt/tokens.py`.

use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};

use super::claims::{parse_duration, validate_claims, Duration, ValidateOptions};
use super::codec::{check_encoding, detect_encoding, json_dumps, json_loads_object, seg_decode, seg_encode};
use super::errors::JwtError;
use super::json::{Json, JsonObject};
use super::keys::{coerce_key, resolve_keys, KeyLike, SinhaKey};
use crate::cipher::aead::{payload_len, wrap};
use crate::encoding::codec::{ct_eq, to_letters};

pub const TYP_SIGNED: &str = "SJWT";
pub const TYP_ENCRYPTED: &str = "SJWE";
pub const ENC_ALG: &str = "SAEAD";
const MAC_ALGS: [(&str, usize); 2] = [("SMAC144", 24), ("SMAC240", 40)];
pub const DEFAULT_ALG: &str = "SMAC144";
pub const MAX_TOKEN_SIZE: usize = 64 * 1024;
pub const MAX_HEADER_SIZE: usize = 4 * 1024;
const RESERVED: [&str; 5] = ["alg", "typ", "enc", "kid", "cty"];
const MAC_LABEL: &[u8] = b"SINHA-JWT-v1\x00";
const AD_LABEL: &[u8] = b"SINHA-JWE-v1\x00";

fn mac_tag_len(alg: &str) -> Option<usize> {
    MAC_ALGS.iter().find(|(a, _)| *a == alg).map(|(_, n)| *n)
}

/// Result of [`decode_complete`].
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: String,
    pub header: JsonObject,
    pub claims: JsonObject,
    pub inner_header: Option<JsonObject>,
    pub key_id: Option<String>,
}

fn clock(now: Option<f64>) -> f64 {
    now.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    })
}

fn build_header(mut base: JsonObject, key: &SinhaKey, headers: Option<&JsonObject>) -> Result<JsonObject, JwtError> {
    let mut extra: Vec<(String, Json)> = Vec::new();
    if let Some(h) = headers {
        let mut bad: Vec<&str> = h.keys().filter(|k| RESERVED.contains(k)).collect();
        if !bad.is_empty() {
            bad.sort();
            return Err(JwtError::Generic(format!("custom headers may not set reserved names: {:?}", bad)));
        }
        for (k, v) in h.iter() {
            extra.push((k.to_string(), v.clone()));
        }
    }
    if let Some(kid) = &key.kid {
        base.insert("kid", Json::Str(kid.clone()));
    }
    for (k, v) in extra {
        base.insert(k, v);
    }
    Ok(base)
}

/// Mirrors the Python union `Mapping | bytes | str` accepted as a payload.
pub enum Payload<'a> {
    Claims(&'a JsonObject),
    Bytes(&'a [u8]),
    Text(&'a str),
}

impl<'a> From<&'a JsonObject> for Payload<'a> {
    fn from(c: &'a JsonObject) -> Self {
        Payload::Claims(c)
    }
}

fn payload_bytes(payload: &Payload) -> Result<Vec<u8>, JwtError> {
    match payload {
        Payload::Claims(c) => json_dumps(&Json::Object((*c).clone())),
        Payload::Text(s) => Ok(s.as_bytes().to_vec()),
        Payload::Bytes(b) => Ok(b.to_vec()),
    }
}

fn mac(key: &SinhaKey, alg: &str, header_raw: &[u8], payload_raw: &[u8]) -> Vec<u8> {
    let mut label = MAC_LABEL.to_vec();
    label.extend_from_slice(alg.as_bytes());
    label.push(0);
    let mut h = key.mac_prefix(&label);
    h.update_bytes(&(header_raw.len() as u32).to_be_bytes());
    h.update_bytes(header_raw);
    h.update_bytes(payload_raw);
    h.digest(3 * mac_tag_len(alg).unwrap_or(0) / 4)
}

fn split<'a>(token: &'a str, counts: &[usize], max_size: usize) -> Result<(&'static str, Vec<&'a str>), JwtError> {
    if token.chars().count() > max_size {
        return Err(JwtError::Decode("token exceeds maximum size".to_string()));
    }
    let enc = detect_encoding(token)?;
    let parts: Vec<&str> = token.split('.').collect();
    if !counts.contains(&parts.len()) {
        let counts_str: Vec<String> = counts.iter().map(|c| c.to_string()).collect();
        return Err(JwtError::Decode(format!(
            "expected {} segments, got {}",
            counts_str.join(" or "),
            parts.len()
        )));
    }
    if parts.iter().any(|p| p.is_empty()) {
        return Err(JwtError::Decode("empty token segment".to_string()));
    }
    Ok((enc, parts))
}

fn parse_header_raw(raw: &[u8]) -> Result<JsonObject, JwtError> {
    if raw.len() > MAX_HEADER_SIZE {
        return Err(JwtError::Decode("header too large".to_string()));
    }
    let header = json_loads_object(raw, "header")?;
    if header.contains_key("crit") {
        return Err(JwtError::UnsupportedAlgorithm("critical header extensions are not supported".to_string()));
    }
    Ok(header)
}

fn parse_header(seg: &str, enc: &str) -> Result<JsonObject, JwtError> {
    parse_header_raw(&seg_decode(seg, enc, false)?)
}

/// Strictly pull the token out of an `Authorization: Bearer <token>` value.
pub fn extract_bearer(header_value: Option<&str>) -> Result<String, JwtError> {
    let value = header_value.ok_or_else(|| JwtError::Decode("missing Authorization header".to_string()))?;
    let parts: Vec<&str> = value.split(' ').collect();
    if parts.len() != 2 || parts[0].to_lowercase() != "bearer" || parts[1].is_empty() {
        return Err(JwtError::Decode("malformed Authorization header".to_string()));
    }
    Ok(parts[1].to_string())
}

/// `"signed"` (3 segments) or `"encrypted"` (4) without any crypto.
pub fn token_type(token: &str) -> Result<&'static str, JwtError> {
    let count = token.matches('.').count() + 1;
    match count {
        3 => Ok("signed"),
        4 => Ok("encrypted"),
        _ => Err(JwtError::Decode("not a Sinhala-JWT (segment count)".to_string())),
    }
}

// --------------------------------------------------------------------------
// signed tokens
// --------------------------------------------------------------------------

/// Create a signed token `header.payload.mac` (payload is *readable*).
pub fn sign(
    payload: Payload,
    key: &KeyLike,
    alg: &str,
    headers: Option<&JsonObject>,
    encoding: &str,
    cty: Option<&str>,
) -> Result<String, JwtError> {
    if mac_tag_len(alg).is_none() {
        return Err(JwtError::UnsupportedAlgorithm(format!("unknown MAC algorithm '{}'", alg)));
    }
    check_encoding(encoding)?;
    let k = coerce_key(key)?;
    let payload_raw = payload_bytes(&payload)?;
    if payload_raw.is_empty() {
        return Err(JwtError::Generic("payload must not be empty".to_string()));
    }
    let mut header = JsonObject::new();
    header.insert("alg", Json::Str(alg.to_string()));
    header.insert("typ", Json::Str(TYP_SIGNED.to_string()));
    let mut header = build_header(header, &k, headers)?;
    if let Some(cty) = cty {
        header.insert("cty", Json::Str(cty.to_string()));
    }
    let header_raw = json_dumps(&Json::Object(header))?;
    let tag = mac(&k, alg, &header_raw, &payload_raw);
    Ok(format!(
        "{}.{}.{}",
        seg_encode(&header_raw, encoding, false)?,
        seg_encode(&payload_raw, encoding, false)?,
        seg_encode(&tag, encoding, true)?
    ))
}

/// Verify the MAC of a signed token and return `(header, payload_bytes)`.
pub fn verify_signature(
    token: &str,
    key: &KeyLike,
    algorithms: &[&str],
    max_size: usize,
) -> Result<(JsonObject, Vec<u8>), JwtError> {
    let (enc, parts) = split(token, &[3], max_size)?;
    let (h, p, t) = (parts[0], parts[1], parts[2]);
    let header_raw = seg_decode(h, enc, false)?;
    let header = parse_header_raw(&header_raw)?;
    if header.get("typ").and_then(|v| v.as_str()) != Some(TYP_SIGNED) {
        return Err(JwtError::UnsupportedAlgorithm("not a signed Sinhala-JWT (typ)".to_string()));
    }
    let alg = header.get("alg").and_then(|v| v.as_str());
    let alg = match alg {
        Some(a) if mac_tag_len(a).is_some() && algorithms.contains(&a) => a,
        _ => return Err(JwtError::UnsupportedAlgorithm("algorithm not accepted".to_string())),
    };
    let tag = seg_decode(t, enc, true)?;
    if tag.len() != 3 * mac_tag_len(alg).unwrap() / 4 {
        return Err(JwtError::InvalidSignature("bad tag length".to_string()));
    }
    let payload_raw = seg_decode(p, enc, false)?;
    let mut ok = false;
    for candidate in resolve_keys(key, &header)? {
        ok |= ct_eq(&mac(&candidate, alg, &header_raw, &payload_raw), &tag);
    }
    if !ok {
        return Err(JwtError::InvalidSignature("signature verification failed".to_string()));
    }
    Ok((header, payload_raw))
}

// --------------------------------------------------------------------------
// encrypted tokens
// --------------------------------------------------------------------------

/// Create an encrypted token `header.nonce.ciphertext.tag` (payload is *secret*).
pub fn encrypt(
    payload: Payload,
    key: &KeyLike,
    headers: Option<&JsonObject>,
    encoding: &str,
    cty: Option<&str>,
) -> Result<String, JwtError> {
    check_encoding(encoding)?;
    let k = coerce_key(key)?;
    let mut header = JsonObject::new();
    header.insert("alg", Json::Str("dir".to_string()));
    header.insert("enc", Json::Str(ENC_ALG.to_string()));
    header.insert("typ", Json::Str(TYP_ENCRYPTED.to_string()));
    let mut header = build_header(header, &k, headers)?;
    if let Some(cty) = cty {
        header.insert("cty", Json::Str(cty.to_string()));
    }
    let header_raw = json_dumps(&Json::Object(header))?;
    let data = payload_bytes(&payload)?;
    let mut framed = (data.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&data);
    let target = payload_len(data.len());
    framed.extend(std::iter::repeat(0u8).take(target - framed.len()));
    let mut nonce = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut ad = AD_LABEL.to_vec();
    ad.extend_from_slice(&header_raw);
    let (ct, tag) = wrap(&k.enc_key(), &nonce, &ad, &framed, false);
    Ok(format!(
        "{}.{}.{}.{}",
        seg_encode(&header_raw, encoding, false)?,
        seg_encode(&nonce, encoding, false)?,
        seg_encode(&ct, encoding, true)?,
        seg_encode(&tag, encoding, false)?
    ))
}

/// Authenticate+decrypt an encrypted token; return `(header, plaintext)`.
pub fn decrypt(token: &str, key: &KeyLike, max_size: usize) -> Result<(JsonObject, Vec<u8>), JwtError> {
    let (enc, parts) = split(token, &[4], max_size)?;
    let (h, n, c, t) = (parts[0], parts[1], parts[2], parts[3]);
    let header_raw = seg_decode(h, enc, false)?;
    let header = parse_header_raw(&header_raw)?;
    if header.get("typ").and_then(|v| v.as_str()) != Some(TYP_ENCRYPTED)
        || header.get("enc").and_then(|v| v.as_str()) != Some(ENC_ALG)
        || header.get("alg").and_then(|v| v.as_str()) != Some("dir")
    {
        return Err(JwtError::UnsupportedAlgorithm("not an encrypted Sinhala-JWT (typ/enc/alg)".to_string()));
    }
    let nonce = seg_decode(n, enc, false)?;
    let ct = seg_decode(c, enc, true)?;
    let tag = seg_decode(t, enc, false)?;
    if nonce.len() != 16 || tag.len() != 16 || ct.len() < 64 || ct.len() % 3 != 0 {
        return Err(JwtError::Decode("bad nonce/tag/ciphertext length".to_string()));
    }
    let mut ad = AD_LABEL.to_vec();
    ad.extend_from_slice(&header_raw);
    let mut result: Option<Vec<u8>> = None;
    for candidate in resolve_keys(key, &header)? {
        let (plain, expect) = wrap(&candidate.enc_key(), &nonce, &ad, &ct, true);
        if ct_eq(&tag, &expect) {
            result = Some(plain);
            break;
        }
    }
    let result = result.ok_or_else(|| JwtError::Decryption("decryption failed (wrong key or tampered token)".to_string()))?;
    if result.len() < 4 {
        return Err(JwtError::Decryption("malformed plaintext frame".to_string()));
    }
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&result[..4]);
    let size = u32::from_be_bytes(len_buf) as usize;
    let trailing_ok = result.get(4 + size..).map(|t| t.iter().all(|&b| b == 0)).unwrap_or(false);
    if 4 + size > result.len() || !trailing_ok || ct.len() != payload_len(size) {
        return Err(JwtError::Decryption("malformed plaintext frame".to_string()));
    }
    Ok((header, result[4..4 + size].to_vec()))
}

// --------------------------------------------------------------------------
// high-level API
// --------------------------------------------------------------------------

fn new_jti() -> String {
    let mut buf = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    to_letters(&buf).expect("12 bytes is a multiple of 3")
}

/// Explicit audience value: one name, or several.
pub enum Audience<'a> {
    One(&'a str),
    Many(&'a [&'a str]),
}

impl<'a> Audience<'a> {
    fn to_json(&self) -> Json {
        match self {
            Audience::One(s) => Json::Str(s.to_string()),
            Audience::Many(list) => Json::Array(list.iter().map(|s| Json::Str(s.to_string())).collect()),
        }
    }
}

/// `jti` request: absent, auto-generated, or an explicit value.
pub enum Jti<'a> {
    No,
    Auto,
    Explicit(&'a str),
}

/// Options for [`build_claims`]; mirrors the Python function's keyword arguments.
pub struct BuildClaimsOptions<'a> {
    pub expires_in: Option<Duration<'a>>,
    pub not_before: Option<Duration<'a>>,
    pub issued_at: bool,
    pub issuer: Option<&'a str>,
    pub audience: Option<Audience<'a>>,
    pub subject: Option<&'a str>,
    pub jti: Jti<'a>,
    pub now: Option<f64>,
}

impl<'a> Default for BuildClaimsOptions<'a> {
    fn default() -> Self {
        BuildClaimsOptions {
            expires_in: Some(Duration::Seconds(3600.0)),
            not_before: None,
            issued_at: true,
            issuer: None,
            audience: None,
            subject: None,
            jti: Jti::No,
            now: None,
        }
    }
}

/// Merge registered claims into `claims` (explicit entries always win).
pub fn build_claims(claims: Option<&JsonObject>, opts: &BuildClaimsOptions) -> Result<JsonObject, JwtError> {
    let mut out = claims.cloned().unwrap_or_default();
    let t = clock(opts.now);
    if opts.issued_at {
        out.setdefault("iat", Json::Int(t as i64));
    }
    if let Some(expires_in) = &opts.expires_in {
        let secs = parse_duration(*expires_in)?;
        out.setdefault("exp", Json::Int((t + secs) as i64));
    }
    if let Some(not_before) = &opts.not_before {
        let secs = parse_duration(*not_before)?;
        out.setdefault("nbf", Json::Int((t + secs) as i64));
    }
    if let Some(issuer) = opts.issuer {
        out.setdefault("iss", Json::Str(issuer.to_string()));
    }
    if let Some(audience) = &opts.audience {
        out.setdefault("aud", audience.to_json());
    }
    if let Some(subject) = opts.subject {
        out.setdefault("sub", Json::Str(subject.to_string()));
    }
    match opts.jti {
        Jti::No => {}
        Jti::Auto => out.setdefault("jti", Json::Str(new_jti())),
        Jti::Explicit(s) => out.setdefault("jti", Json::Str(s.to_string())),
    }
    Ok(out)
}

pub enum Mode {
    Sign,
    Encrypt,
    Nested,
}

/// Options for [`encode`]; mirrors the Python function's keyword arguments.
pub struct EncodeOptions<'a> {
    pub mode: Mode,
    pub encryption_key: Option<&'a KeyLike<'a>>,
    pub claims_opts: BuildClaimsOptions<'a>,
    pub headers: Option<&'a JsonObject>,
    pub alg: &'a str,
    pub encoding: &'a str,
}

impl<'a> Default for EncodeOptions<'a> {
    fn default() -> Self {
        EncodeOptions {
            mode: Mode::Sign,
            encryption_key: None,
            claims_opts: BuildClaimsOptions::default(),
            headers: None,
            alg: DEFAULT_ALG,
            encoding: "sinhala",
        }
    }
}

/// Issue a token.
pub fn encode(claims: Option<&JsonObject>, key: &KeyLike, opts: &EncodeOptions) -> Result<String, JwtError> {
    let body = build_claims(claims, &opts.claims_opts)?;
    match opts.mode {
        Mode::Sign => sign(Payload::Claims(&body), key, opts.alg, opts.headers, opts.encoding, None),
        Mode::Encrypt => encrypt(Payload::Claims(&body), key, opts.headers, opts.encoding, None),
        Mode::Nested => {
            let inner = sign(Payload::Claims(&body), key, opts.alg, None, "b64", None)?;
            let enc_key = opts.encryption_key.unwrap_or(key);
            encrypt(Payload::Text(&inner), enc_key, opts.headers, opts.encoding, Some(TYP_SIGNED))
        }
    }
}

/// Options for [`decode_complete`]; mirrors the Python function's keyword arguments.
pub struct DecodeOptions<'a> {
    pub encryption_key: Option<&'a KeyLike<'a>>,
    pub accept: &'a [&'a str],
    pub algorithms: &'a [&'a str],
    pub issuer: Option<&'a [&'a str]>,
    pub audience: Option<&'a [&'a str]>,
    pub subject: Option<&'a str>,
    pub required: &'a [&'a str],
    pub require_exp: bool,
    pub leeway: Duration<'a>,
    pub max_age: Option<Duration<'a>>,
    pub now: Option<f64>,
    pub revocations: Option<&'a dyn Fn(&str) -> bool>,
    pub max_size: usize,
}

impl<'a> Default for DecodeOptions<'a> {
    fn default() -> Self {
        DecodeOptions {
            encryption_key: None,
            accept: &["signed", "encrypted", "nested"],
            algorithms: &["SMAC144", "SMAC240"],
            issuer: None,
            audience: None,
            subject: None,
            required: &[],
            require_exp: true,
            leeway: Duration::Seconds(0.0),
            max_age: None,
            now: None,
            revocations: None,
            max_size: MAX_TOKEN_SIZE,
        }
    }
}

/// Verify/decrypt `token`, validate claims, return a [`Token`].
pub fn decode_complete(token: &str, key: &KeyLike, opts: &DecodeOptions) -> Result<Token, JwtError> {
    let kind_guess = token_type(token)?;
    let mut inner_header: Option<JsonObject> = None;
    let header;
    let raw;
    let kind;

    if kind_guess == "signed" {
        if !opts.accept.contains(&"signed") {
            return Err(JwtError::UnsupportedAlgorithm("signed tokens are not accepted here".to_string()));
        }
        let (h, r) = verify_signature(token, key, opts.algorithms, opts.max_size)?;
        header = h;
        raw = r;
        kind = "signed".to_string();
    } else {
        if !(opts.accept.contains(&"encrypted") || opts.accept.contains(&"nested")) {
            return Err(JwtError::UnsupportedAlgorithm("encrypted tokens are not accepted here".to_string()));
        }
        let enc_key = opts.encryption_key.unwrap_or(key);
        let (outer, plain) = decrypt(token, enc_key, opts.max_size)?;
        if outer.get("cty").and_then(|v| v.as_str()) == Some(TYP_SIGNED) {
            if !opts.accept.contains(&"nested") {
                return Err(JwtError::UnsupportedAlgorithm("nested tokens are not accepted here".to_string()));
            }
            let inner_token = String::from_utf8(plain).map_err(|_| JwtError::Decode("nested token is not UTF-8".to_string()))?;
            let (ih, r) = verify_signature(&inner_token, key, opts.algorithms, opts.max_size)?;
            inner_header = Some(ih);
            raw = r;
            header = outer;
            kind = "nested".to_string();
        } else {
            if !opts.accept.contains(&"encrypted") {
                return Err(JwtError::UnsupportedAlgorithm("encrypted-only tokens are not accepted here".to_string()));
            }
            header = outer;
            raw = plain;
            kind = "encrypted".to_string();
        }
    }

    let claims = json_loads_object(&raw, "claims")?;
    let leeway = parse_duration(opts.leeway)?;
    let max_age = match &opts.max_age {
        None => None,
        Some(d) => Some(parse_duration(*d)?),
    };
    let vopts = ValidateOptions {
        leeway,
        issuer: opts.issuer,
        audience: opts.audience,
        subject: opts.subject,
        required: opts.required,
        max_age,
        require_exp: opts.require_exp,
    };
    validate_claims(&claims, clock(opts.now), &vopts)?;

    if let Some(is_revoked) = opts.revocations {
        for ident_key in ["jti", "fam"] {
            if let Some(Json::Str(ident)) = claims.get(ident_key) {
                if is_revoked(ident) {
                    return Err(JwtError::RevokedToken("token has been revoked".to_string()));
                }
            }
        }
    }
    let kid = inner_header
        .as_ref()
        .unwrap_or(&header)
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    Ok(Token {
        kind,
        header,
        claims,
        inner_header,
        key_id: kid,
    })
}

/// Like [`decode_complete`] but returns just the claims dict.
pub fn decode(token: &str, key: &KeyLike, opts: &DecodeOptions) -> Result<JsonObject, JwtError> {
    Ok(decode_complete(token, key, opts)?.claims)
}

/// Result of [`inspect_unverified`].
pub struct Unverified {
    pub encoding: String,
    pub header: JsonObject,
    pub claims: Option<JsonObject>,
    pub verified: bool,
}

/// Peek at the header (and, for *signed* tokens, claims) WITHOUT trusting them.
pub fn inspect_unverified(token: &str) -> Result<Unverified, JwtError> {
    let (enc, parts) = split(token, &[3, 4], MAX_TOKEN_SIZE)?;
    let header = parse_header(parts[0], enc)?;
    let claims = if parts.len() == 3 {
        seg_decode(parts[1], enc, false).ok().and_then(|raw| json_loads_object(&raw, "claims").ok())
    } else {
        None
    };
    Ok(Unverified {
        encoding: enc.to_string(),
        header,
        claims,
        verified: false,
    })
}

/// Re-encode a token as `"sinhala"` or `"b64"` *without any key*.
pub fn recode(token: &str, encoding: &str) -> Result<String, JwtError> {
    check_encoding(encoding)?;
    let (enc, parts) = split(token, &[3, 4], MAX_TOKEN_SIZE)?;
    if enc == encoding {
        return Ok(token.to_string());
    }
    let exact: Vec<bool> = if parts.len() == 3 {
        vec![false, false, true]
    } else {
        vec![false, false, true, false]
    };
    let mut raws = Vec::with_capacity(parts.len());
    for (p, e) in parts.iter().zip(exact.iter()) {
        raws.push(seg_decode(p, enc, *e)?);
    }
    let mut segs = Vec::with_capacity(raws.len());
    for (r, e) in raws.iter().zip(exact.iter()) {
        segs.push(seg_encode(r, encoding, *e)?);
    }
    Ok(segs.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::keys::SinhaKey;

    fn claims_with(pairs: &[(&str, Json)]) -> JsonObject {
        let mut o = JsonObject::new();
        for (k, v) in pairs {
            o.insert(*k, v.clone());
        }
        o
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = SinhaKey::generate(None);
        let claims = claims_with(&[("sub", Json::Str("user-1".to_string()))]);
        let token = encode(Some(&claims), &KeyLike::Key(&key), &EncodeOptions::default()).unwrap();
        let decoded = decode(&token, &KeyLike::Key(&key), &DecodeOptions::default()).unwrap();
        assert_eq!(decoded.get("sub").unwrap().as_str(), Some("user-1"));
    }

    #[test]
    fn encrypt_mode_roundtrip() {
        let key = SinhaKey::generate(None);
        let claims = claims_with(&[("secret", Json::Str("value".to_string()))]);
        let mut opts = EncodeOptions::default();
        opts.mode = Mode::Encrypt;
        let token = encode(Some(&claims), &KeyLike::Key(&key), &opts).unwrap();
        let mut dopts = DecodeOptions::default();
        let decoded = decode(&token, &KeyLike::Key(&key), &dopts).unwrap();
        assert_eq!(decoded.get("secret").unwrap().as_str(), Some("value"));
        dopts.accept = &["signed"];
        assert!(decode(&token, &KeyLike::Key(&key), &dopts).is_err());
    }

    #[test]
    fn nested_mode_roundtrip() {
        let key = SinhaKey::generate(None);
        let claims = claims_with(&[("x", Json::Int(1))]);
        let mut opts = EncodeOptions::default();
        opts.mode = Mode::Nested;
        let token = encode(Some(&claims), &KeyLike::Key(&key), &opts).unwrap();
        let decoded = decode_complete(&token, &KeyLike::Key(&key), &DecodeOptions::default()).unwrap();
        assert_eq!(decoded.kind, "nested");
        assert_eq!(decoded.claims.get("x").unwrap().as_f64(), Some(1.0));
    }

    #[test]
    fn expired_rejected() {
        let key = SinhaKey::generate(None);
        let mut opts = EncodeOptions::default();
        opts.claims_opts.expires_in = Some(Duration::Seconds(0.0));
        let token = encode(None, &KeyLike::Key(&key), &opts).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(decode(&token, &KeyLike::Key(&key), &DecodeOptions::default()).is_err());
    }

    #[test]
    fn recode_roundtrip() {
        let key = SinhaKey::generate(None);
        let token = encode(None, &KeyLike::Key(&key), &EncodeOptions::default()).unwrap();
        let b64 = recode(&token, "b64").unwrap();
        let back = recode(&b64, "sinhala").unwrap();
        assert_eq!(back, token);
    }
}
