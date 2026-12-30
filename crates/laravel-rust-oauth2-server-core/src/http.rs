//! Framework-free PSR-7-style HTTP request, response, header parsing, and URL encoding helpers.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Authenticated OAuth 2.0 request attributes attached by `ResourceServer` / `BearerTokenValidator`.
///
/// Mirrors PHP PSR-7 request attributes:
/// - `oauth_access_token_id`
/// - `oauth_client_id`
/// - `oauth_user_id`
/// - `oauth_scopes`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthRequestAttributes {
    /// The verified JWT `jti` claim (`oauth_access_token_id`).
    pub access_token_id: String,
    /// The verified JWT `aud` client identifier (`oauth_client_id`).
    pub client_id: String,
    /// The verified JWT `sub` identifier (`oauth_user_id`).
    pub user_id: String,
    /// The verified JWT `scopes` list (`oauth_scopes`).
    pub scopes: Vec<String>,
}

/// Framework-free HTTP server request matching PHP's PSR-7 `ServerRequestInterface`.
#[derive(Clone, Default)]
pub struct OAuthRequest {
    method: String,
    headers: BTreeMap<String, Vec<String>>,
    query_params: BTreeMap<String, String>,
    body_params: BTreeMap<String, String>,
    server_params: BTreeMap<String, String>,
    attributes: Option<OAuthRequestAttributes>,
}

impl fmt::Debug for OAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthRequest")
            .field("method", &self.method)
            .field("header_names", &self.headers.keys().collect::<Vec<_>>())
            .field("query_keys", &self.query_params.keys().collect::<Vec<_>>())
            .field("body_keys", &self.body_params.keys().collect::<Vec<_>>())
            .field("has_attributes", &self.attributes.is_some())
            .finish()
    }
}

impl OAuthRequest {
    /// Creates an empty HTTP request with the given method (e.g. `"GET"`, `"POST"`).
    #[must_use]
    pub fn new(method: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            ..Self::default()
        }
    }

    /// Returns the HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Adds a header value (header names are matched case-insensitively).
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let key = name.into().to_ascii_lowercase();
        self.headers.entry(key).or_default().push(value.into());
        self
    }

    /// Replaces a header with a single value.
    #[must_use]
    pub fn with_replaced_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let key = name.into().to_ascii_lowercase();
        self.headers.insert(key, vec![value.into()]);
        self
    }

    /// Sets a query string parameter.
    #[must_use]
    pub fn with_query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query_params.insert(key.into(), value.into());
        self
    }

    /// Sets multiple query string parameters.
    #[must_use]
    pub fn with_query_params<I, K, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in params {
            self.query_params.insert(k.into(), v.into());
        }
        self
    }

    /// Sets a parsed form body parameter.
    #[must_use]
    pub fn with_body_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.body_params.insert(key.into(), value.into());
        self
    }

    /// Sets multiple parsed form body parameters.
    #[must_use]
    pub fn with_body_params<I, K, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in params {
            self.body_params.insert(k.into(), v.into());
        }
        self
    }

    /// Sets a server parameter (e.g., `PHP_AUTH_USER`).
    #[must_use]
    pub fn with_server_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.server_params.insert(key.into(), value.into());
        self
    }

    /// Attaches validated OAuth attributes to this request.
    #[must_use]
    pub fn with_oauth_attributes(mut self, attributes: OAuthRequestAttributes) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// Returns the attached OAuth attributes, if validated by `ResourceServer`.
    #[must_use]
    pub fn oauth_attributes(&self) -> Option<&OAuthRequestAttributes> {
        self.attributes.as_ref()
    }

    /// Returns all values for a header (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> &[String] {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the first value for a header, if present.
    #[must_use]
    pub fn first_header(&self, name: &str) -> Option<&str> {
        self.header(name).first().map(String::as_str)
    }

    /// Reports whether the request has a non-empty `Authorization` header.
    #[must_use]
    pub fn has_non_empty_authorization_header(&self) -> bool {
        self.first_header("authorization").is_some_and(|v| !v.is_empty())
    }

    /// Returns a query parameter value trimmed (or `None` if missing/blank), matching PHP `AbstractGrant::getQueryStringParameter`.
    #[must_use]
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query_params
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    /// Returns whether a raw query parameter key exists (even if empty).
    #[must_use]
    pub fn has_query_param(&self, key: &str) -> bool {
        self.query_params.contains_key(key)
    }

    /// Returns the raw query parameter map.
    #[must_use]
    pub fn query_params(&self) -> &BTreeMap<String, String> {
        &self.query_params
    }

    /// Returns a form body parameter value trimmed (or `None` if missing/blank), matching PHP `AbstractGrant::getRequestParameter`.
    #[must_use]
    pub fn body_param(&self, key: &str) -> Option<&str> {
        self.body_params
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    /// Returns the raw form body parameter map.
    #[must_use]
    pub fn body_params(&self) -> &BTreeMap<String, String> {
        &self.body_params
    }

    /// Returns a server parameter value trimmed (or `None` if missing/blank).
    #[must_use]
    pub fn server_param(&self, key: &str) -> Option<&str> {
        self.server_params
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }
}

/// Framework-free HTTP response matching PHP's PSR-7 `ResponseInterface`.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Default for OAuthResponse {
    fn default() -> Self {
        Self::new(200)
    }
}

impl OAuthResponse {
    /// Creates a response with the given HTTP status code.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            body: String::new(),
        }
    }

    /// Sets the HTTP status code.
    #[must_use]
    pub const fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Sets a response header (replacing any existing value for the same lowercase key).
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .insert(name.into().to_ascii_lowercase(), value.into());
        self
    }

    /// Sets the response body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = body.into();
        self
    }

    /// Returns the HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the response headers (lowercase header names).
    #[must_use]
    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Returns a single header value (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// Returns the response body.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }
}

/// Decoded HTTP Basic Auth credentials with zeroized secret storage.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BasicAuthCredentials {
    /// Decoded client identifier (non-empty).
    pub username: String,
    /// Decoded client secret (may be empty).
    pub password: String,
}

impl fmt::Debug for BasicAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuthCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Extracts HTTP Basic Auth credentials from an `Authorization: Basic ...` header.
///
/// Mirrors PHP `AbstractGrant::getBasicAuthCredentials`. Rejects control characters and
/// malformed base64.
#[must_use]
pub fn parse_basic_auth(request: &OAuthRequest) -> Option<BasicAuthCredentials> {
    let header = request.first_header("authorization")?;
    if header.len() > 8192 || has_control_chars(header) {
        return None;
    }
    let prefix = header.get(..6)?;
    if !prefix.eq_ignore_ascii_case("Basic ") {
        return None;
    }
    let encoded = header.get(6..)?;
    let decoded_bytes = STANDARD.decode(encoded).ok()?;
    let decoded = String::from_utf8(decoded_bytes).ok()?;
    let (username, password) = decoded.split_once(':')?;
    if username.is_empty() || has_control_chars(username) || has_control_chars(password) {
        return None;
    }
    Some(BasicAuthCredentials {
        username: username.to_owned(),
        password: password.to_owned(),
    })
}

/// Extracts a Bearer token from an `Authorization` header.
///
/// Mirrors PHP `BearerTokenValidator::validateAuthorization` (case-insensitive `Bearer ` prefix)
/// while rejecting control characters (`\r`, `\n`, NUL).
#[must_use]
pub fn parse_bearer_token(header: &str) -> Option<String> {
    if has_control_chars(header) {
        return None;
    }
    let trimmed_start = header.trim_start();
    if !trimmed_start.get(..7)?.eq_ignore_ascii_case("Bearer ") {
        return None;
    }
    let token = trimmed_start.get(7..)?.trim();
    if token.is_empty() {
        return None;
    }
    Some(token.to_owned())
}

/// Checks whether a string contains ASCII control characters (`\r`, `\n`, NUL, etc.).
#[must_use]
pub fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Encodes key-value pairs using `application/x-www-form-urlencoded` (RFC 1738, `+` for spaces),
/// matching PHP's `http_build_query`.
#[must_use]
pub fn build_query_string<'a, I>(params: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        serializer.append_pair(k, v);
    }
    serializer.finish()
}

/// Appends encoded query or fragment parameters to a redirect URI.
///
/// Mirrors PHP `AbstractAuthorizeGrant::makeRedirectUri`.
#[must_use]
pub fn make_redirect_uri<'a, I>(uri: &str, params: I, delimiter: char) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let query = build_query_string(params);
    let sep = if uri.contains(delimiter) { '&' } else { delimiter };
    format!("{uri}{sep}{query}")
}

impl std::fmt::Debug for OAuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OAuthResponse([REDACTED])")
    }
}

impl OAuthRequestAttributes {
    /// Whether the subject equals the client ID. Keep user and client namespaces separate.
    #[must_use]
    pub fn is_client_token(&self) -> bool {
        self.client_id == self.user_id
    }
}
