//! High-level issuer: access/refresh pairs, rotation, reuse detection.
//! Direct port of `sinha/jwt/issuer.py` (simplified to a single signing key
//! rather than the full `KeyLike` union, for a leaner Rust port).

use rand::RngCore;

use super::claims::{parse_duration, Duration};
use super::errors::JwtError;
use super::json::{Json, JsonObject};
use super::keys::{coerce_key, KeyLike, SinhaKey};
use super::revocation::RevocationList;
use super::tokens::{
    decode_complete, encode, inspect_unverified, Audience, BuildClaimsOptions, DecodeOptions, EncodeOptions, Jti,
    Mode, Token, Unverified, DEFAULT_ALG,
};
use crate::encoding::codec::to_letters;

pub struct TokenPair {
    pub access: String,
    pub refresh: String,
    pub family: String,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
}

fn new_family() -> String {
    let mut buf = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    to_letters(&buf).expect("12 bytes is a multiple of 3")
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Configure once, then `issue` / `verify` / `refresh` / `revoke`.
pub struct SinhaJWT {
    pub key: SinhaKey,
    pub encryption_key: Option<SinhaKey>,
    pub mode: &'static str,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub leeway: f64,
    pub access_ttl: f64,
    pub refresh_ttl: f64,
    pub family_ttl: f64,
    pub algorithm: String,
    pub encoding: String,
    pub revocations: RevocationList,
}

pub struct SinhaJWTOptions<'a> {
    pub encryption_key: Option<&'a SinhaKey>,
    pub mode: &'static str,
    pub issuer: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub leeway: Duration<'a>,
    pub access_ttl: Duration<'a>,
    pub refresh_ttl: Duration<'a>,
    pub family_ttl: Duration<'a>,
    pub algorithm: &'a str,
    pub encoding: &'a str,
}

impl<'a> Default for SinhaJWTOptions<'a> {
    fn default() -> Self {
        SinhaJWTOptions {
            encryption_key: None,
            mode: "sign",
            issuer: None,
            audience: None,
            leeway: Duration::Seconds(0.0),
            access_ttl: Duration::Text("15m"),
            refresh_ttl: Duration::Text("7d"),
            family_ttl: Duration::Text("30d"),
            algorithm: DEFAULT_ALG,
            encoding: "sinhala",
        }
    }
}

impl SinhaJWT {
    pub fn new(key: SinhaKey, opts: &SinhaJWTOptions) -> Result<Self, JwtError> {
        coerce_key(&KeyLike::Key(&key))?; // fail fast on a bad key
        Ok(SinhaJWT {
            key,
            encryption_key: opts.encryption_key.cloned(),
            mode: opts.mode,
            issuer: opts.issuer.map(String::from),
            audience: opts.audience.map(String::from),
            leeway: parse_duration(opts.leeway)?,
            access_ttl: parse_duration(opts.access_ttl)?,
            refresh_ttl: parse_duration(opts.refresh_ttl)?,
            family_ttl: parse_duration(opts.family_ttl)?,
            algorithm: opts.algorithm.to_string(),
            encoding: opts.encoding.to_string(),
            revocations: RevocationList::default(),
        })
    }

    fn mode_enum(&self) -> Mode {
        match self.mode {
            "encrypt" => Mode::Encrypt,
            "nested" => Mode::Nested,
            _ => Mode::Sign,
        }
    }

    fn key_like(&self) -> KeyLike {
        KeyLike::Key(&self.key)
    }

    fn enc_key_like(&self) -> KeyLike {
        match &self.encryption_key {
            Some(k) => KeyLike::Key(k),
            None => KeyLike::Key(&self.key),
        }
    }

    pub fn issue(
        &self,
        subject: Option<&str>,
        claims: Option<&JsonObject>,
        ttl: Option<f64>,
        audience: Option<&str>,
        token_use: Option<&str>,
        jti: bool,
    ) -> Result<String, JwtError> {
        let mut body = claims.cloned().unwrap_or_default();
        if let Some(u) = token_use {
            body.setdefault("use", Json::Str(u.to_string()));
        }
        let enc_key_like = self.enc_key_like();
        let opts = EncodeOptions {
            mode: self.mode_enum(),
            encryption_key: Some(&enc_key_like),
            claims_opts: BuildClaimsOptions {
                expires_in: Some(Duration::Seconds(ttl.unwrap_or(self.access_ttl))),
                not_before: None,
                issued_at: true,
                issuer: self.issuer.as_deref(),
                audience: audience.or(self.audience.as_deref()).map(Audience::One),
                subject,
                jti: if jti { Jti::Auto } else { Jti::No },
                now: None,
            },
            headers: None,
            alg: &self.algorithm,
            encoding: &self.encoding,
        };
        encode(Some(&body), &self.key_like(), &opts)
    }

    pub fn issue_pair(&self, subject: &str, claims: Option<&JsonObject>, family: Option<&str>) -> Result<TokenPair, JwtError> {
        let fam = family.map(String::from).unwrap_or_else(new_family);
        let now = now_secs() as i64;
        let mut base = claims.cloned().unwrap_or_default();
        base.insert("fam", Json::Str(fam.clone()));
        base.insert("fiat", Json::Int(now));
        let access = self.issue(Some(subject), Some(&base), Some(self.access_ttl), None, Some("access"), true)?;
        let refresh = self.issue(Some(subject), Some(&base), Some(self.refresh_ttl), None, Some("refresh"), true)?;
        Ok(TokenPair {
            access,
            refresh,
            family: fam,
            access_expires_at: now + self.access_ttl as i64,
            refresh_expires_at: now + self.refresh_ttl as i64,
        })
    }

    pub fn verify_complete(
        &self,
        token: &str,
        audience: Option<&str>,
        subject: Option<&str>,
        token_use: Option<&str>,
        once: bool,
        check_revocation: bool,
    ) -> Result<Token, JwtError> {
        let accept: &[&str] = match self.mode {
            "encrypt" => &["encrypted"],
            "nested" => &["nested"],
            _ => &["signed", "encrypted", "nested"],
        };
        let required: Vec<&str> = if once { vec!["jti"] } else { vec![] };
        let aud_slice: Option<Vec<&str>> = audience.or(self.audience.as_deref()).map(|a| vec![a]);
        let iss_slice: Option<Vec<&str>> = self.issuer.as_deref().map(|i| vec![i]);
        let revoke_closure = |ident: &str| self.revocations.is_revoked(ident);
        let revoke_check: Option<&dyn Fn(&str) -> bool> = if check_revocation {
            Some(&revoke_closure)
        } else {
            None
        };
        let enc_key_like = self.enc_key_like();
        let dopts = DecodeOptions {
            encryption_key: Some(&enc_key_like),
            accept,
            algorithms: &["SMAC144", "SMAC240"],
            issuer: iss_slice.as_deref(),
            audience: aud_slice.as_deref(),
            subject,
            required: &required,
            require_exp: true,
            leeway: Duration::Seconds(self.leeway),
            max_age: None,
            now: None,
            revocations: revoke_check,
            max_size: super::tokens::MAX_TOKEN_SIZE,
        };
        let tok = decode_complete(token, &self.key_like(), &dopts)?;

        if once && check_revocation {
            if let Some(Json::Str(fam)) = tok.claims.get("fam") {
                if self.revocations.is_revoked(fam) {
                    return Err(JwtError::RevokedToken("token has been revoked".to_string()));
                }
            }
        }
        let use_claim = tok.claims.get("use").and_then(|v| v.as_str());
        match token_use {
            None => {
                if use_claim == Some("refresh") {
                    return Err(JwtError::InvalidClaim("refresh tokens cannot be used here".to_string()));
                }
            }
            Some("any") => {}
            Some(expected) => {
                if use_claim != Some(expected) {
                    return Err(JwtError::InvalidClaim(format!("token is not a '{}' token", expected)));
                }
            }
        }
        if once {
            let jti = tok.claims.get("jti").and_then(|v| v.as_str()).map(String::from);
            let exp = tok.claims.get("exp").and_then(|v| v.as_f64());
            if let Some(jti) = jti {
                let consumed = self
                    .revocations
                    .consume(&format!("once:{}", jti), exp)
                    .map_err(|e| JwtError::Generic(e.to_string()))?;
                if !consumed {
                    return Err(JwtError::Replay("one-time token was already used".to_string()));
                }
            }
        }
        Ok(tok)
    }

    pub fn verify(&self, token: &str) -> Result<JsonObject, JwtError> {
        Ok(self.verify_complete(token, None, None, None, false, true)?.claims)
    }

    fn family_until(&self, claims: &JsonObject) -> Option<f64> {
        let fiat = claims.get("fiat").and_then(|v| v.as_f64())?;
        Some(fiat + self.family_ttl + self.refresh_ttl + self.access_ttl + self.leeway)
    }

    pub fn revoke(&self, token_or_jti: &str, family: bool) -> Result<(), JwtError> {
        if token_or_jti.contains('.') {
            let claims = self.verify_complete(token_or_jti, None, None, Some("any"), false, false)?.claims;
            let field = if family { "fam" } else { "jti" };
            let ident = claims
                .get(field)
                .and_then(|v| v.as_str())
                .ok_or_else(|| JwtError::InvalidClaim("token has no jti/fam to revoke".to_string()))?
                .to_string();
            let until = if family {
                self.family_until(&claims)
            } else {
                claims.get("exp").and_then(|v| v.as_f64())
            };
            self.revocations.revoke(&ident, until).map_err(|e| JwtError::Generic(e.to_string()))?;
        } else {
            self.revocations.revoke(token_or_jti, None).map_err(|e| JwtError::Generic(e.to_string()))?;
        }
        Ok(())
    }

    pub fn revoke_family(&self, family: &str) -> Result<(), JwtError> {
        let until = now_secs() + self.family_ttl + self.refresh_ttl + self.leeway;
        self.revocations.revoke(family, Some(until)).map_err(|e| JwtError::Generic(e.to_string()))
    }

    pub fn refresh(&self, refresh_token: &str, extra_claims: Option<&JsonObject>) -> Result<TokenPair, JwtError> {
        let tok = self.verify_complete(refresh_token, None, None, Some("refresh"), false, false)?;
        let c = &tok.claims;
        let jti = c.get("jti").and_then(|v| v.as_str()).map(String::from);
        let fam = c.get("fam").and_then(|v| v.as_str()).map(String::from);
        let sub = c.get("sub").and_then(|v| v.as_str()).map(String::from);
        let (jti, fam, sub) = match (jti, fam, sub) {
            (Some(j), Some(f), Some(s)) => (j, f, s),
            _ => return Err(JwtError::InvalidClaim("refresh token lacks jti/fam/sub".to_string())),
        };
        if self.revocations.is_revoked(&fam) {
            return Err(JwtError::RevokedToken("token family has been revoked".to_string()));
        }
        let fiat = c
            .get("fiat")
            .and_then(|v| v.as_f64())
            .ok_or_else(|| JwtError::InvalidClaim("refresh token lacks 'fiat'".to_string()))?;
        if now_secs() - fiat >= self.family_ttl {
            return Err(JwtError::ExpiredToken("session lifetime exceeded; log in again".to_string()));
        }
        let exp = c.get("exp").and_then(|v| v.as_f64());
        let consumed = self.revocations.consume(&jti, exp).map_err(|e| JwtError::Generic(e.to_string()))?;
        if !consumed {
            let until = self.family_until(c);
            self.revocations.revoke(&fam, until).map_err(|e| JwtError::Generic(e.to_string()))?;
            return Err(JwtError::Replay("refresh token reuse detected; family revoked".to_string()));
        }
        let skip = ["iat", "exp", "nbf", "iss", "aud", "sub", "jti", "use", "fam", "fiat"];
        let mut carry = JsonObject::new();
        for (k, v) in c.iter() {
            if !skip.contains(&k) {
                carry.insert(k.to_string(), v.clone());
            }
        }
        if let Some(extra) = extra_claims {
            for (k, v) in extra.iter() {
                carry.insert(k.to_string(), v.clone());
            }
        }
        self.issue_pair(&sub, Some(&carry), Some(&fam))
    }

    /// Unverified header/claims (debugging only).
    pub fn peek(token: &str) -> Result<Unverified, JwtError> {
        inspect_unverified(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify_pair() {
        let key = SinhaKey::generate(None);
        let opts = SinhaJWTOptions {
            issuer: Some("my-api"),
            audience: Some("web"),
            ..Default::default()
        };
        let jwt = SinhaJWT::new(key, &opts).unwrap();
        let pair = jwt.issue_pair("user-42", None, None).unwrap();
        let claims = jwt.verify(&pair.access).unwrap();
        assert_eq!(claims.get("sub").unwrap().as_str(), Some("user-42"));
    }

    #[test]
    fn refresh_rotates_and_detects_replay() {
        let key = SinhaKey::generate(None);
        let jwt = SinhaJWT::new(key, &SinhaJWTOptions::default()).unwrap();
        let pair = jwt.issue_pair("user-1", None, None).unwrap();
        let pair2 = jwt.refresh(&pair.refresh, None).unwrap();
        assert_eq!(pair2.family, pair.family);
        assert!(jwt.refresh(&pair.refresh, None).is_err()); // replay
    }
}
