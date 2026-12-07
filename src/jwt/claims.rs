//! Registered-claim handling: durations and validation (RFC 7519 §4.1 style).
//! Direct port of `sinha/jwt/claims.py`.

use super::errors::JwtError;
use super::json::{Json, JsonObject};

/// Mirrors the Python union `int | float | str | timedelta` accepted by
/// `parse_duration` (a `timedelta` is just pre-converted to seconds by the
/// caller in this port).
#[derive(Clone, Copy)]
pub enum Duration<'a> {
    Seconds(f64),
    Text(&'a str),
}

impl<'a> From<f64> for Duration<'a> {
    fn from(v: f64) -> Self {
        Duration::Seconds(v)
    }
}
impl<'a> From<i64> for Duration<'a> {
    fn from(v: i64) -> Self {
        Duration::Seconds(v as f64)
    }
}
impl<'a> From<&'a str> for Duration<'a> {
    fn from(v: &'a str) -> Self {
        Duration::Text(v)
    }
}

const UNITS: [(char, f64); 5] = [('s', 1.0), ('m', 60.0), ('h', 3600.0), ('d', 86400.0), ('w', 604800.0)];

fn unit_multiplier(c: char) -> f64 {
    UNITS.iter().find(|(u, _)| *u == c).map(|(_, m)| *m).unwrap_or(1.0)
}

fn parse_duration_text(text: &str) -> Result<f64, JwtError> {
    let cleaned: String = text
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err(JwtError::Generic(format!("invalid duration {:?}", text)));
    }
    let chars: Vec<char> = cleaned.chars().collect();
    let mut i = 0usize;
    let mut total = 0.0f64;
    while i < chars.len() {
        let start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return Err(JwtError::Generic(format!("invalid duration {:?}", text)));
        }
        if i < chars.len() && chars[i] == '.' {
            let dot = i;
            let frac_start = i + 1;
            let mut j = frac_start;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j > frac_start {
                i = j;
            } else {
                i = dot; // leave the lone '.' unconsumed -> next loop errors
            }
        }
        let number_str: String = chars[start..i].iter().collect();
        let number: f64 = number_str
            .parse()
            .map_err(|_| JwtError::Generic(format!("invalid duration {:?}", text)))?;
        let unit = if i < chars.len() && "smhdw".contains(chars[i]) {
            let u = chars[i];
            i += 1;
            u
        } else {
            's'
        };
        total += number * unit_multiplier(unit);
    }
    Ok(total)
}

/// Seconds from `900`, `"15m"`, `"1h30m"`, `"7d"`.
pub fn parse_duration(value: Duration) -> Result<f64, JwtError> {
    let seconds = match value {
        Duration::Seconds(s) => s,
        Duration::Text(t) => parse_duration_text(t)?,
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(JwtError::Generic("duration must be a finite, non-negative number".to_string()));
    }
    Ok(seconds)
}

fn number_claim(claims: &JsonObject, name: &str) -> Result<Option<f64>, JwtError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Json::Int(i)) => Ok(Some(*i as f64)),
        Some(Json::Float(f)) if f.is_finite() => Ok(Some(*f)),
        _ => Err(JwtError::InvalidClaim(format!("claim '{}' must be a finite NumericDate", name))),
    }
}

fn expect_str_claim<'a>(claims: &'a JsonObject, name: &str) -> Result<Option<&'a str>, JwtError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Json::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(JwtError::InvalidClaim(format!("claim '{}' must be a string", name))),
    }
}

/// Options for [`validate_claims`]; mirrors the Python function's keyword arguments.
#[derive(Default)]
pub struct ValidateOptions<'a> {
    pub leeway: f64,
    pub issuer: Option<&'a [&'a str]>,
    pub audience: Option<&'a [&'a str]>,
    pub subject: Option<&'a str>,
    pub required: &'a [&'a str],
    pub max_age: Option<f64>,
    pub require_exp: bool,
}

/// Raise a specific [`JwtError`] variant if `claims` fail validation.
pub fn validate_claims(claims: &JsonObject, now: f64, opts: &ValidateOptions) -> Result<(), JwtError> {
    let mut needed: std::collections::BTreeSet<&str> = opts.required.iter().copied().collect();
    if opts.require_exp {
        needed.insert("exp");
    }
    for name in needed {
        if !claims.contains_key(name) {
            return Err(JwtError::MissingClaim(format!("missing required claim '{}'", name)));
        }
    }

    let exp = number_claim(claims, "exp")?;
    let nbf = number_claim(claims, "nbf")?;
    let iat = number_claim(claims, "iat")?;
    if let Some(exp) = exp {
        if now - opts.leeway >= exp {
            return Err(JwtError::ExpiredToken("token has expired".to_string()));
        }
    }
    if let Some(nbf) = nbf {
        if now + opts.leeway < nbf {
            return Err(JwtError::ImmatureToken("token is not valid yet (nbf)".to_string()));
        }
    }
    if let Some(iat) = iat {
        if now + opts.leeway < iat {
            return Err(JwtError::ImmatureToken("token was issued in the future (iat)".to_string()));
        }
    }
    if let Some(max_age) = opts.max_age {
        let iat = iat.ok_or_else(|| JwtError::MissingClaim("max_age check requires an 'iat' claim".to_string()))?;
        if now - opts.leeway > iat + max_age {
            return Err(JwtError::ExpiredToken("token is older than max_age".to_string()));
        }
    }

    let iss = expect_str_claim(claims, "iss")?;
    expect_str_claim(claims, "jti")?;
    let sub = expect_str_claim(claims, "sub")?;
    if let Some(allowed) = opts.issuer {
        let iss = iss.ok_or_else(|| JwtError::MissingClaim("missing required claim 'iss'".to_string()))?;
        if !allowed.contains(&iss) {
            return Err(JwtError::InvalidIssuer("unexpected issuer".to_string()));
        }
    }
    if let Some(subject) = opts.subject {
        let sub = sub.ok_or_else(|| JwtError::MissingClaim("missing required claim 'sub'".to_string()))?;
        if sub != subject {
            return Err(JwtError::InvalidSubject("unexpected subject".to_string()));
        }
    }

    if let Some(aud_value) = claims.get("aud") {
        let aud_set: Vec<&str> = match aud_value {
            Json::Str(s) => vec![s.as_str()],
            Json::Array(items) => {
                let mut v = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Json::Str(s) => v.push(s.as_str()),
                        _ => return Err(JwtError::InvalidClaim("claim 'aud' must be a string or list of strings".to_string())),
                    }
                }
                v
            }
            _ => return Err(JwtError::InvalidClaim("claim 'aud' must be a string or list of strings".to_string())),
        };
        match opts.audience {
            None => return Err(JwtError::InvalidAudience("token has an audience but none was expected".to_string())),
            Some(wanted) => {
                if !aud_set.iter().any(|a| wanted.contains(a)) {
                    return Err(JwtError::InvalidAudience("unexpected audience".to_string()));
                }
            }
        }
    } else if opts.audience.is_some() {
        return Err(JwtError::MissingClaim("missing required claim 'aud'".to_string()));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration(Duration::Text("15m")).unwrap(), 900.0);
        assert_eq!(parse_duration(Duration::Text("1h30m")).unwrap(), 5400.0);
        assert_eq!(parse_duration(Duration::Text("7d")).unwrap(), 604800.0);
        assert_eq!(parse_duration(Duration::Seconds(900.0)).unwrap(), 900.0);
        assert!(parse_duration(Duration::Text("")).is_err());
        assert!(parse_duration(Duration::Text("abc")).is_err());
        assert!(parse_duration(Duration::Seconds(-1.0)).is_err());
    }

    #[test]
    fn expired_detection() {
        let mut claims = JsonObject::new();
        claims.insert("exp", Json::Int(100));
        let opts = ValidateOptions::default();
        assert!(validate_claims(&claims, 200.0, &opts).is_err());
        assert!(validate_claims(&claims, 50.0, &opts).is_ok());
    }
}
