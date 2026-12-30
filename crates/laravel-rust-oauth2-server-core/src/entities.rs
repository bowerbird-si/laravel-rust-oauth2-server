//! OAuth 2.0 domain entities matching PHP's `League\OAuth2\Server\Entities\*` and `RequestTypes\*`.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// OAuth 2.0 client entity corresponding to PHP's `ClientEntityInterface`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// Unique client identifier (`client_id`).
    pub id: String,
    /// Human-readable client display name.
    pub name: String,
    /// Pre-registered redirect URIs (exact match required; loopback port rule per RFC 8252).
    pub redirect_uris: Vec<String>,
    /// Whether this client can keep a secret confidential (`true`) or is public (`false`).
    pub is_confidential: bool,
    /// Optional allowlist of grant type identifiers (`None` allows any enabled grant).
    pub allowed_grants: Option<Vec<String>>,
}

impl Client {
    /// Creates a new confidential or public client with a single redirect URI.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        redirect_uri: impl Into<String>,
        is_confidential: bool,
    ) -> Self {
        let uri = redirect_uri.into();
        let redirect_uris = if uri.is_empty() { Vec::new() } else { vec![uri] };
        Self {
            id: id.into(),
            name: name.into(),
            redirect_uris,
            is_confidential,
            allowed_grants: None,
        }
    }

    /// Creates a client with multiple registered redirect URIs.
    #[must_use]
    pub fn with_redirect_uris(mut self, uris: Vec<String>) -> Self {
        self.redirect_uris = uris;
        self
    }

    /// Restricts this client to specific OAuth 2.0 grant identifiers.
    #[must_use]
    pub fn with_allowed_grants(mut self, grants: Vec<String>) -> Self {
        self.allowed_grants = Some(grants);
        self
    }

    /// Reports whether this client is authorized to use `grant_type`.
    ///
    /// Mirrors PHP `ClientEntityInterface::supportsGrantType()`.
    #[must_use]
    pub fn supports_grant_type(&self, grant_type: &str) -> bool {
        match &self.allowed_grants {
            None => true,
            Some(grants) => grants.iter().any(|g| g == grant_type),
        }
    }

    /// Returns the sole registered redirect URI if the client has exactly one non-empty URI.
    #[must_use]
    pub fn single_redirect_uri(&self) -> Option<&str> {
        if self.redirect_uris.len() == 1 {
            let uri = self.redirect_uris[0].as_str();
            if !uri.is_empty() {
                return Some(uri);
            }
        }
        None
    }
}

/// Zeroized confidential client secret wrapper for repository storage.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClientSecret(String);

impl ClientSecret {
    /// Wraps a raw client secret string.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Returns the raw secret bytes for constant-time comparison.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret([REDACTED])")
    }
}

/// OAuth 2.0 scope entity corresponding to PHP's `ScopeEntityInterface`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Scope {
    /// Scope identifier string (e.g. `"read"`, `"write"`).
    pub id: String,
}

impl Scope {
    /// Creates a scope entity with the given identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

/// OAuth 2.0 resource owner entity corresponding to PHP's `UserEntityInterface`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// Unique user identifier (`sub`).
    pub id: String,
}

impl User {
    /// Creates a user entity with the given identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

/// Issued access token entity corresponding to PHP's `AccessTokenEntityInterface`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken {
    /// Unique access token identifier (`jti`).
    pub id: String,
    /// Client that requested this token.
    pub client: Client,
    /// Resource owner identifier (`None` for client credentials grant).
    pub user_id: Option<String>,
    /// Finalized granted scopes.
    pub scopes: Vec<Scope>,
    /// Expiration Unix timestamp in seconds.
    pub expires_at: i64,
    /// Signed compact JWT representation (redacted in `Debug`).
    pub jwt: String,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("id", &self.id)
            .field("client_id", &self.client.id)
            .field("user_id", &self.user_id)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("jwt", &"[REDACTED]")
            .finish()
    }
}

impl AccessToken {
    /// Returns the JWT subject (`user_id` if present, otherwise `client.id`).
    #[must_use]
    pub fn subject(&self) -> &str {
        self.user_id.as_deref().unwrap_or(&self.client.id)
    }

    /// Returns scope identifiers as `Vec<String>`.
    #[must_use]
    pub fn scope_ids(&self) -> Vec<String> {
        self.scopes.iter().map(|s| s.id.clone()).collect()
    }
}

/// Authorization code entity corresponding to PHP's `AuthCodeEntityInterface`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCode {
    /// Unique authorization code identifier (`auth_code_id`).
    pub id: String,
    /// Client to which the code was issued.
    pub client: Client,
    /// Resource owner identifier.
    pub user_id: String,
    /// Redirect URI sent in the authorization request (if any).
    pub redirect_uri: Option<String>,
    /// Granted scopes.
    pub scopes: Vec<Scope>,
    /// Expiration Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Refresh token entity corresponding to PHP's `RefreshTokenEntityInterface`.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshToken {
    /// Unique refresh token identifier (`refresh_token_id`).
    pub id: String,
    /// Identifier of the paired access token (`access_token_id`).
    pub access_token_id: String,
    /// Client identifier (`client_id`).
    pub client_id: String,
    /// Resource owner identifier (`user_id`).
    pub user_id: Option<String>,
    /// Granted scope identifiers.
    pub scopes: Vec<String>,
    /// Expiration Unix timestamp in seconds.
    pub expires_at: i64,
}

/// RFC 8628 device authorization code entity corresponding to PHP's `DeviceCodeEntityInterface`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCode {
    /// Unique device verification code (`device_code`).
    pub id: String,
    /// Short user verification code (`user_code`, 8 consonant chars).
    pub user_code: String,
    /// Client that initiated the device flow.
    pub client: Client,
    /// Resource owner identifier once completed by the user.
    pub user_id: Option<String>,
    /// Requested scopes.
    pub scopes: Vec<Scope>,
    /// End-user verification URI.
    pub verification_uri: String,
    /// Minimum polling interval in seconds.
    pub interval: u64,
    /// Whether the user approved the request.
    pub user_approved: bool,
    /// Unix timestamp of the last token polling attempt.
    pub last_polled_at: Option<i64>,
    /// Expiration Unix timestamp in seconds.
    pub expires_at: i64,
}

impl DeviceCode {
    /// Returns `verification_uri?user_code=<user_code>`, matching PHP `DeviceCodeTrait::getVerificationUriComplete()`.
    #[must_use]
    pub fn verification_uri_complete(&self) -> String {
        format!("{}?user_code={}", self.verification_uri, self.user_code)
    }
}

/// Validated authorization request corresponding to PHP's `RequestTypes\AuthorizationRequest`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// Identifier of the grant handling this authorization request (`"authorization_code"` or `"implicit"`).
    pub grant_type_id: String,
    /// Validated OAuth client.
    pub client: Client,
    /// Authenticated resource owner (set by the application before `complete_authorization_request`).
    pub user: Option<User>,
    /// Explicit `redirect_uri` query parameter (if provided).
    pub redirect_uri: Option<String>,
    /// Opaque `state` query parameter (if provided).
    pub state: Option<String>,
    /// Validated scopes requested by the client.
    pub scopes: Vec<Scope>,
    /// PKCE `code_challenge` (RFC 7636).
    pub code_challenge: Option<String>,
    /// PKCE `code_challenge_method` (`"S256"` or `"plain"`).
    pub code_challenge_method: Option<String>,
    /// Whether the resource owner approved the authorization request.
    pub authorization_approved: bool,
}

impl AuthorizationRequest {
    /// Attaches the authenticated user entity.
    pub fn set_user(&mut self, user: User) {
        self.user = Some(user);
    }

    /// Marks the request as approved (`true`) or denied (`false`).
    pub fn set_authorization_approved(&mut self, approved: bool) {
        self.authorization_approved = approved;
    }
}

impl std::fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceCode([REDACTED])")
    }
}

impl std::fmt::Debug for AuthCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthCode([REDACTED])")
    }
}

impl std::fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RefreshToken([REDACTED])")
    }
}

impl std::fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizationRequest([REDACTED])")
    }
}
