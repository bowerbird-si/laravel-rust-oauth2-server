//! OAuth 2.0 server error types matching PHP's `OAuthServerException` and `UniqueTokenIdentifierConstraintViolationException`.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value};

use crate::http::{OAuthRequest, OAuthResponse, build_query_string};

#[derive(Clone, PartialEq, Eq)]
struct OAuthServerErrorInner {
    message: String,
    code: u16,
    error_type: String,
    http_status_code: u16,
    hint: Option<String>,
    redirect_uri: Option<String>,
    www_authenticate: Option<String>,
}

/// Typed OAuth 2.0 server error corresponding to PHP's `League\OAuth2\Server\Exception\OAuthServerException`.
///
/// Never embeds private keys, encryption keys, passphrases, client secrets, or raw bearer tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthServerError {
    inner: Box<OAuthServerErrorInner>,
}

impl fmt::Debug for OAuthServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthServerError")
            .field("code", &self.inner.code)
            .field("error_type", &self.inner.error_type)
            .field("http_status_code", &self.inner.http_status_code)
            .field("message", &self.inner.message)
            .field("hint", &self.inner.hint)
            .field("has_redirect", &self.inner.redirect_uri.is_some())
            .finish()
    }
}

impl fmt::Display for OAuthServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.inner.error_type, self.inner.message)
    }
}

impl std::error::Error for OAuthServerError {}

impl OAuthServerError {
    /// Creates a custom OAuth server error with explicit fields.
    #[must_use]
    pub fn new(
        message: impl Into<String>,
        code: u16,
        error_type: impl Into<String>,
        http_status_code: u16,
        hint: Option<String>,
        redirect_uri: Option<String>,
    ) -> Self {
        Self {
            inner: Box::new(OAuthServerErrorInner {
                message: message.into(),
                code,
                error_type: error_type.into(),
                http_status_code,
                hint,
                redirect_uri,
                www_authenticate: None,
            }),
        }
    }

    /// Mirrors `OAuthServerException::unsupportedGrantType()` (code 2, HTTP 400).
    #[must_use]
    pub fn unsupported_grant_type() -> Self {
        Self::new(
            "The authorization grant type is not supported by the authorization server.",
            2,
            "unsupported_grant_type",
            400,
            Some("Check that all required parameters have been provided".to_owned()),
            None,
        )
    }

    /// Mirrors `OAuthServerException::invalidRequest($parameter, $hint)` (code 3, HTTP 400).
    #[must_use]
    pub fn invalid_request(parameter: &str, hint: Option<&str>) -> Self {
        let resolved_hint = match hint {
            Some(h) => h.to_owned(),
            None => format!("Check the `{parameter}` parameter"),
        };
        Self::new(
            "The request is missing a required parameter, includes an invalid parameter value, \
             includes a parameter more than once, or is otherwise malformed.",
            3,
            "invalid_request",
            400,
            Some(resolved_hint),
            None,
        )
    }

    /// Mirrors `OAuthServerException::invalidClient($serverRequest)` (code 4, HTTP 401).
    ///
    /// Includes `WWW-Authenticate: Basic realm="OAuth"` or `Bearer realm="OAuth"` when the request
    /// carried a non-empty `Authorization` header (RFC 6749 Section 5.2).
    #[must_use]
    pub fn invalid_client(request: &OAuthRequest) -> Self {
        let mut err = Self::new(
            "Client authentication failed",
            4,
            "invalid_client",
            401,
            None,
            None,
        );
        if let Some(auth) = request.first_header("authorization")
            && !auth.is_empty()
        {
            let scheme = if auth.starts_with("Bearer") {
                "Bearer"
            } else {
                "Basic"
            };
            err.inner.www_authenticate = Some(format!("{scheme} realm=\"OAuth\""));
        }
        err
    }

    /// Mirrors `OAuthServerException::invalidScope($scope, $redirectUri)` (code 5, HTTP 400 or 302).
    #[must_use]
    pub fn invalid_scope(scope: &str, redirect_uri: Option<String>) -> Self {
        let hint = if scope.is_empty() {
            "Specify a scope in the request or set a default scope".to_owned()
        } else {
            format!("Check the `{}` scope", html_escape_quotes(scope))
        };
        Self::new(
            "The requested scope is invalid, unknown, or malformed",
            5,
            "invalid_scope",
            400,
            Some(hint),
            redirect_uri,
        )
    }

    /// Mirrors `OAuthServerException::invalidCredentials()` (code 6, HTTP 400).
    #[must_use]
    pub fn invalid_credentials() -> Self {
        Self::new(
            "The user credentials were incorrect.",
            6,
            "invalid_grant",
            400,
            None,
            None,
        )
    }

    /// Mirrors `OAuthServerException::serverError($hint)` (code 7, HTTP 500).
    #[must_use]
    pub fn server_error(hint: &str) -> Self {
        Self::new(
            format!(
                "The authorization server encountered an unexpected condition which prevented \
                 it from fulfilling the request: {hint}"
            ),
            7,
            "server_error",
            500,
            None,
            None,
        )
    }

    /// Mirrors `OAuthServerException::invalidRefreshToken($hint)` (code 8, HTTP 400).
    #[must_use]
    pub fn invalid_refresh_token(hint: Option<&str>) -> Self {
        Self::new(
            "The refresh token is invalid.",
            8,
            "invalid_grant",
            400,
            hint.map(ToOwned::to_owned),
            None,
        )
    }

    /// Mirrors `OAuthServerException::accessDenied($hint, $redirectUri)` (code 9, HTTP 401 or 302).
    #[must_use]
    pub fn access_denied(hint: Option<&str>, redirect_uri: Option<String>) -> Self {
        Self::new(
            "The resource owner or authorization server denied the request.",
            9,
            "access_denied",
            401,
            hint.map(ToOwned::to_owned),
            redirect_uri,
        )
    }

    /// Mirrors `OAuthServerException::invalidGrant($hint = '')` (code 10, HTTP 400).
    #[must_use]
    pub fn invalid_grant(hint: &str) -> Self {
        Self::new(
            "The provided authorization grant (e.g., authorization code, resource owner \
             credentials) or refresh token is invalid, expired, revoked, does not match the \
             redirection URI used in the authorization request, or was issued to another client.",
            10,
            "invalid_grant",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// Mirrors `OAuthServerException::expiredToken($hint)` (code 11, HTTP 400).
    #[must_use]
    pub fn expired_token(hint: Option<&str>) -> Self {
        Self::new(
            "The `device_code` has expired and the device authorization session has concluded.",
            11,
            "expired_token",
            400,
            hint.map(ToOwned::to_owned),
            None,
        )
    }

    /// Mirrors `OAuthServerException::authorizationPending($hint = '')` (code 12, HTTP 400).
    #[must_use]
    pub fn authorization_pending(hint: &str) -> Self {
        Self::new(
            "The authorization request is still pending as the end user hasn't yet completed \
             the user interaction steps. The client SHOULD repeat the Access Token Request to \
             the token endpoint",
            12,
            "authorization_pending",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// Mirrors `OAuthServerException::slowDown($hint = '')` (code 13, HTTP 400).
    #[must_use]
    pub fn slow_down(hint: &str) -> Self {
        Self::new(
            "The authorization request is still pending and polling should continue, but the \
             interval MUST be increased by 5 seconds for this and all subsequent requests.",
            13,
            "slow_down",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// Mirrors `OAuthServerException::unauthorizedClient($hint)` (code 14, HTTP 400).
    #[must_use]
    pub fn unauthorized_client(hint: Option<&str>) -> Self {
        Self::new(
            "The authenticated client is not authorized to use this authorization grant type.",
            14,
            "unauthorized_client",
            400,
            hint.map(ToOwned::to_owned),
            None,
        )
    }

    /// Mirrors `UniqueTokenIdentifierConstraintViolationException::create()` (code 100, HTTP 500).
    #[must_use]
    pub fn unique_token_identifier_constraint_violation() -> Self {
        Self::new(
            "Could not create unique access token identifier",
            100,
            "access_token_duplicate",
            500,
            None,
            None,
        )
    }

    /// Returns the OAuth 2.0 error string (e.g. `"invalid_request"`, `"invalid_grant"`).
    #[must_use]
    pub fn error_type(&self) -> &str {
        &self.inner.error_type
    }

    /// Returns the numeric PHP exception code.
    #[must_use]
    pub fn code(&self) -> u16 {
        self.inner.code
    }

    /// Returns the error description message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.inner.message
    }

    /// Returns the HTTP status code (before considering redirect 302).
    #[must_use]
    pub fn http_status_code(&self) -> u16 {
        self.inner.http_status_code
    }

    /// Returns the optional hint string.
    #[must_use]
    pub fn hint(&self) -> Option<&str> {
        self.inner.hint.as_deref()
    }

    /// Reports whether this error should redirect to a validated client redirect URI.
    #[must_use]
    pub fn has_redirect(&self) -> bool {
        self.inner.redirect_uri.is_some()
    }

    /// Returns the redirect URI if present.
    #[must_use]
    pub fn redirect_uri(&self) -> Option<&str> {
        self.inner.redirect_uri.as_deref()
    }

    /// Returns the JSON payload entries (`error`, `error_description`, and optional `hint`).
    #[must_use]
    pub fn payload(&self) -> Vec<(&'static str, &str)> {
        let mut out = vec![
            ("error", self.inner.error_type.as_str()),
            ("error_description", self.inner.message.as_str()),
        ];
        if let Some(hint) = &self.inner.hint {
            out.push(("hint", hint.as_str()));
        }
        out
    }

    /// Returns the payload as a `serde_json::Value` object.
    #[must_use]
    pub fn payload_json(&self) -> Value {
        let mut map = Map::new();
        for (k, v) in self.payload() {
            map.insert(k.to_owned(), Value::String(v.to_owned()));
        }
        Value::Object(map)
    }

    /// Returns the HTTP headers for a JSON error response.
    ///
    /// Mirrors PHP `OAuthServerException::getHttpHeaders()`.
    #[must_use]
    pub fn http_headers(&self) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        if let Some(www) = &self.inner.www_authenticate {
            headers.insert("www-authenticate".to_owned(), www.clone());
        }
        headers
    }

    /// Converts this error into an [`OAuthResponse`].
    ///
    /// Mirrors PHP `OAuthServerException::generateHttpResponse($response, $useFragment)`.
    #[must_use]
    pub fn to_http_response(&self, use_fragment: bool) -> OAuthResponse {
        if let Some(base) = &self.inner.redirect_uri {
            let delimiter = if use_fragment {
                if base.contains('#') { '&' } else { '#' }
            } else if base.contains('?') {
                '&'
            } else {
                '?'
            };
            let query = build_query_string(self.payload());
            let location = format!("{base}{delimiter}{query}");
            return OAuthResponse::new(302).with_header("location", location);
        }

        let mut resp = OAuthResponse::new(self.inner.http_status_code);
        for (k, v) in self.http_headers() {
            resp = resp.with_header(k, v);
        }
        let body = serde_json::to_string(&self.payload_json())
            .unwrap_or_else(|_| r#"{"error":"server_error"}"#.to_owned());
        resp.with_body(body)
    }
}

/// Escapes HTML special characters matching PHP `htmlspecialchars($s, ENT_QUOTES, 'UTF-8', false)`.
fn html_escape_quotes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#039;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Errors returned by key loading, Defuse encryption/decryption, or configuration validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Invalid configuration entry, identified without its value.
    #[error("invalid configuration: {0}")]
    InvalidSetting(&'static str),
    /// Key material could not be parsed or failed cryptographic validation.
    #[error("invalid cryptographic key")]
    InvalidKey,
    /// RSA key modulus size is outside the allowed 2048..=8192 bit range.
    #[error("RSA key size must be between 2048 and 8192 bits")]
    WeakOrOversizedRsaKey,
    /// Key file could not be read.
    #[error("unable to read key file")]
    Io,
    /// Key file permissions are too permissive on Unix.
    #[error("insecure key file permissions")]
    InsecurePermissions,
    /// Defuse ciphertext format, header, or authentication tag verification failed.
    #[error("ciphertext decryption or authentication failed")]
    DecryptionFailed,
    /// OS random number generator failed.
    #[error("random number generation failed")]
    RandomnessFailed,
    /// Encryption or signing operation failed.
    #[error("cryptographic operation failed")]
    OperationFailed,
    /// Configured lifetime or parameter is out of bounds.
    #[error("invalid lifetime bound: {0}")]
    InvalidLifetime(&'static str),
}

/// Errors returned by persistence repositories.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RepositoryError {
    /// Token or code identifier collided with an existing record.
    ///
    /// Mirrors PHP `UniqueTokenIdentifierConstraintViolationException`.
    #[error("unique token identifier constraint violation")]
    UniqueConstraintViolation,
    /// Underlying storage failure.
    #[error("repository storage error: {0}")]
    Storage(String),
}
