//! RS256 JWT access token signing and strict verification.
//!
//! Mirrors PHP `AccessTokenTrait::convertToJWT` and `BearerTokenValidator`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::Value;

use crate::crypt_key::{PrivateKey, PublicKey};
use crate::error::OAuthServerError;
use crate::json::{MAX_JSON_BYTES, parse_strict_json};

/// Maximum compact JWT length accepted by the resource server (16 KiB).
pub const MAX_JWT_BYTES: usize = MAX_JSON_BYTES;

/// Maximum permitted clock leeway in seconds (1 hour).
pub const MAX_LEEWAY_SECS: u64 = 3600;

/// Verified claims of an OAuth 2.0 JWT access token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessTokenClaims {
    /// Audience (`aud` — client identifier).
    pub aud: String,
    /// Unique token identifier (`jti`).
    pub jti: String,
    /// Issued-at Unix timestamp (`iat`).
    pub iat: i64,
    /// Not-before Unix timestamp (`nbf`).
    pub nbf: i64,
    /// Expiration Unix timestamp (`exp`), optional only when loose mode is explicitly enabled.
    pub exp: Option<i64>,
    /// Subject (`sub` — user identifier or client identifier for client credentials).
    pub sub: String,
    /// Granted scope identifiers (`scopes`).
    pub scopes: Vec<String>,
}

#[derive(Serialize)]
struct JwtClaimsWire<'a> {
    aud: &'a str,
    jti: &'a str,
    iat: i64,
    nbf: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
    sub: &'a str,
    scopes: &'a [String],
}

/// Signs an RS256 JWT matching PHP `AccessTokenTrait::convertToJWT` and `lcobucci/jwt` 5.7.0.
pub fn sign_access_token(
    private_key: &PrivateKey,
    claims: &AccessTokenClaims,
) -> Result<String, OAuthServerError> {
    let header_json = r#"{"typ":"JWT","alg":"RS256"}"#;

    let wire = JwtClaimsWire {
        aud: &claims.aud,
        jti: &claims.jti,
        iat: claims.iat,
        nbf: claims.nbf,
        exp: claims.exp,
        sub: &claims.sub,
        scopes: &claims.scopes,
    };

    let payload_json = serde_json::to_string(&wire)
        .map_err(|_| OAuthServerError::server_error("failed to serialize access token claims"))?;

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");

    let sig = private_key
        .sign_rs256(signing_input.as_bytes())
        .map_err(|_| OAuthServerError::server_error("failed to sign access token"))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies an RS256 compact JWT access token against `public_key` and time bounds.
///
/// Enforces:
/// - Maximum length ([`MAX_JWT_BYTES`]), 3 canonical unpadded base64url segments, no whitespace.
/// - Strict duplicate-key-rejecting JSON parsing for header and payload.
/// - Pinned `alg == "RS256"` (unconditionally rejects `none`, `HS*`, `ES*`, embedded `jwk`/`jku`/`x5u`/`x5c`, unknown `crit`).
/// - Cryptographic RS256 verification before trusting claims.
/// - Checked `i64` time comparisons for `exp` (required when `require_exp` is `true`), `nbf`, and `iat` with bounded `leeway_secs`.
pub fn verify_access_token(
    public_key: &PublicKey,
    jwt: &str,
    now_unix: i64,
    leeway_secs: u64,
    require_exp: bool,
) -> Result<AccessTokenClaims, OAuthServerError> {
    if jwt.is_empty()
        || jwt.len() > MAX_JWT_BYTES
        || jwt
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(OAuthServerError::access_denied(
            Some("The JWT string must have two dots"),
            None,
        ));
    }

    let mut segments = jwt.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (segments.next(), segments.next(), segments.next(), segments.next())
    else {
        return Err(OAuthServerError::access_denied(
            Some("The JWT string must have two dots"),
            None,
        ));
    };

    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(OAuthServerError::access_denied(
            Some("Access token could not be verified"),
            None,
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| OAuthServerError::access_denied(Some("Invalid JWT header encoding"), None))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| OAuthServerError::access_denied(Some("Invalid JWT payload encoding"), None))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| OAuthServerError::access_denied(Some("Access token could not be verified"), None))?;

    let header_val = parse_strict_json(&header_bytes)
        .map_err(|_| OAuthServerError::access_denied(Some("Invalid JWT header JSON"), None))?;
    let header_obj = header_val
        .as_object()
        .ok_or_else(|| OAuthServerError::access_denied(Some("Invalid JWT header JSON"), None))?;

    // Pin algorithm strictly to RS256; reject alg:none, HS*, embedded key headers, and crit.
    match header_obj.get("alg").and_then(Value::as_str) {
        Some("RS256") => {}
        _ => {
            return Err(OAuthServerError::access_denied(
                Some("Access token could not be verified"),
                None,
            ));
        }
    }
    for forbidden in ["crit", "jwk", "jku", "x5u", "x5c"] {
        if header_obj.contains_key(forbidden) {
            return Err(OAuthServerError::access_denied(
                Some("Access token could not be verified"),
                None,
            ));
        }
    }

    let signing_input = format!("{header_b64}.{payload_b64}");
    public_key
        .verify_rs256(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| OAuthServerError::access_denied(Some("Access token could not be verified"), None))?;

    let payload_val = parse_strict_json(&payload_bytes)
        .map_err(|_| OAuthServerError::access_denied(Some("Invalid JWT payload JSON"), None))?;
    let claims = payload_val
        .as_object()
        .ok_or_else(|| OAuthServerError::access_denied(Some("Invalid JWT payload JSON"), None))?;

    let leeway = i64::try_from(leeway_secs.min(MAX_LEEWAY_SECS)).unwrap_or(3600);

    // Validate exp (required by default; supports numeric int or float from lcobucci/jwt).
    let exp = match claims.get("exp") {
        Some(v) => {
            let ts = parse_jwt_timestamp(v)?;
            let deadline = ts.checked_add(leeway).ok_or_else(|| {
                OAuthServerError::access_denied(Some("Access token could not be verified"), None)
            })?;
            if now_unix >= deadline {
                return Err(OAuthServerError::access_denied(
                    Some("Access token could not be verified"),
                    None,
                ));
            }
            Some(ts)
        }
        None if require_exp => {
            return Err(OAuthServerError::access_denied(
                Some("Access token could not be verified"),
                None,
            ));
        }
        None => None,
    };

    // Validate nbf if present.
    let nbf = match claims.get("nbf") {
        Some(v) => {
            let ts = parse_jwt_timestamp(v)?;
            let earliest = ts.checked_sub(leeway).ok_or_else(|| {
                OAuthServerError::access_denied(Some("Access token could not be verified"), None)
            })?;
            if now_unix < earliest {
                return Err(OAuthServerError::access_denied(
                    Some("Access token could not be verified"),
                    None,
                ));
            }
            ts
        }
        None => 0,
    };

    // Validate iat if present (cannot be in the future beyond leeway).
    let iat = match claims.get("iat") {
        Some(v) => {
            let ts = parse_jwt_timestamp(v)?;
            let earliest = ts.checked_sub(leeway).ok_or_else(|| {
                OAuthServerError::access_denied(Some("Access token could not be verified"), None)
            })?;
            if now_unix < earliest {
                return Err(OAuthServerError::access_denied(
                    Some("Access token could not be verified"),
                    None,
                ));
            }
            ts
        }
        None => 0,
    };

    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::access_denied(Some("Access token could not be verified"), None))?
        .to_owned();

    let aud = match claims.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Array(arr)) => arr
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OAuthServerError::access_denied(Some("Access token could not be verified"), None))?
            .to_owned(),
        _ => {
            return Err(OAuthServerError::access_denied(
                Some("Access token could not be verified"),
                None,
            ));
        }
    };

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::access_denied(Some("Access token could not be verified"), None))?
        .to_owned();

    let scopes = match claims.get("scopes") {
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    OAuthServerError::access_denied(Some("Access token could not be verified"), None)
                })?;
                out.push(s.to_owned());
            }
            out
        }
        None => Vec::new(),
        _ => {
            return Err(OAuthServerError::access_denied(
                Some("Access token could not be verified"),
                None,
            ));
        }
    };

    Ok(AccessTokenClaims {
        aud,
        jti,
        iat,
        nbf,
        exp,
        sub,
        scopes,
    })
}

fn parse_jwt_timestamp(v: &Value) -> Result<i64, OAuthServerError> {
    if let Some(i) = v.as_i64() {
        return Ok(i);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f <= (i64::MAX as f64)
    {
        return Ok(f.trunc() as i64);
    }
    Err(OAuthServerError::access_denied(
        Some("Access token could not be verified"),
        None,
    ))
}
