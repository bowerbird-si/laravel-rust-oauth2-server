//! Redirect URI validation (RFC 6749 + RFC 8252 §7.3) and PKCE code challenge verifiers (RFC 7636).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::http::has_control_chars;

/// Trait matching PHP's `RedirectUriValidatorInterface`.
pub trait RedirectUriValidator: Send + Sync {
    /// Returns `true` if `redirect_uri` is allowed.
    fn validate_redirect_uri(&self, redirect_uri: &str) -> bool;
}

/// Exact redirect URI validator with RFC 8252 Section 7.3 loopback port matching.
///
/// Mirrors PHP `League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator`.
/// Rejects prefix matching, loose matching, fragments (`#`), and control characters.
#[derive(Clone, Debug)]
pub struct DefaultRedirectUriValidator {
    allowed_uris: Vec<String>,
}

impl DefaultRedirectUriValidator {
    /// Creates a validator for one or more pre-registered client redirect URIs.
    #[must_use]
    pub fn new(allowed_uris: Vec<String>) -> Self {
        Self { allowed_uris }
    }

    // Preserve every byte outside the port, including dot segments and escapes.
    fn strip_port(uri: &str) -> Option<String> {
        let rest = uri.strip_prefix("http://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, suffix) = rest.split_at(end);
        let host = ["127.0.0.1", "[::1]"]
            .into_iter()
            .find(|h| authority.starts_with(h))?;
        if authority != host {
            let port = authority[host.len()..].strip_prefix(':')?;
            if port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
                return None;
            }
        }
        Some(format!("http://{host}{suffix}"))
    }
}

impl RedirectUriValidator for DefaultRedirectUriValidator {
    fn validate_redirect_uri(&self, redirect_uri: &str) -> bool {
        if redirect_uri.is_empty() || has_control_chars(redirect_uri) || redirect_uri.contains('#') {
            return false;
        }

        let Ok(parsed) = Url::parse(redirect_uri) else {
            return false;
        };
        if matches!(
            parsed.scheme(),
            "javascript" | "data" | "vbscript" | "blob" | "file"
        ) {
            return false;
        }
        if let Some(candidate_no_port) = Self::strip_port(redirect_uri) {
            return self.allowed_uris.iter().any(|allowed| {
                !allowed.contains('#')
                    && Self::strip_port(allowed).as_deref() == Some(candidate_no_port.as_str())
            });
        }

        self.allowed_uris.iter().any(|allowed| allowed == redirect_uri)
    }
}

/// Trait matching PHP's `CodeChallengeVerifierInterface`.
pub trait CodeChallengeVerifier: Send + Sync {
    /// Returns the PKCE method name (`"S256"` or `"plain"`).
    fn method(&self) -> &'static str;

    /// Verifies `code_verifier` against `code_challenge` in constant time.
    fn verify_code_challenge(&self, code_verifier: &str, code_challenge: &str) -> bool;
}

/// RFC 7636 `S256` PKCE verifier (`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`).
///
/// Mirrors PHP `League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier`.
#[derive(Clone, Copy, Debug, Default)]
pub struct S256Verifier;

impl S256Verifier {
    /// Computes the `S256` code challenge for a `code_verifier`.
    #[must_use]
    pub fn compute_challenge(code_verifier: &str) -> String {
        let digest = Sha256::digest(code_verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }
}

impl CodeChallengeVerifier for S256Verifier {
    fn method(&self) -> &'static str {
        "S256"
    }

    fn verify_code_challenge(&self, code_verifier: &str, code_challenge: &str) -> bool {
        let computed = Self::compute_challenge(code_verifier);
        bool::from(computed.as_bytes().ct_eq(code_challenge.as_bytes()))
    }
}

/// RFC 7636 `plain` PKCE verifier (constant-time equality).
///
/// Mirrors PHP `League\OAuth2\Server\CodeChallengeVerifiers\PlainVerifier`.
/// Disabled by default in `AuthCodeGrant`; opt in via `allow_plain_pkce(true)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlainVerifier;

impl CodeChallengeVerifier for PlainVerifier {
    fn method(&self) -> &'static str {
        "plain"
    }

    fn verify_code_challenge(&self, code_verifier: &str, code_challenge: &str) -> bool {
        bool::from(code_verifier.as_bytes().ct_eq(code_challenge.as_bytes()))
    }
}

/// Validates RFC 7636 Section 4.1 / 4.2 syntax (`^[A-Za-z0-9\-._~]{43,128}$`).
#[must_use]
pub fn is_valid_pkce_token(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}
