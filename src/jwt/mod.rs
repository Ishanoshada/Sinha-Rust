//! Sinhala-JWT: zero-dependency JSON Web Tokens built on Sinha's MAC and AEAD.
//! Mirrors the `sinha.jwt` Python package.

pub mod claims;
pub mod codec;
pub mod errors;
pub mod issuer;
pub mod json;
pub mod keys;
pub mod revocation;
pub mod tokens;

pub use claims::{parse_duration, validate_claims, Duration, ValidateOptions};
pub use errors::JwtError;
pub use issuer::{SinhaJWT, SinhaJWTOptions, TokenPair};
pub use json::{Json, JsonObject};
pub use keys::{coerce_key, generate_key, resolve_keys, KeyLike, KeyRing, SinhaKey};
pub use revocation::RevocationList;
pub use tokens::{
    build_claims, decode, decode_complete, encode, extract_bearer, inspect_unverified, recode, sign,
    token_type, verify_signature, Audience, BuildClaimsOptions, DecodeOptions, EncodeOptions, Jti, Mode,
    Payload, Token, Unverified, DEFAULT_ALG,
};
