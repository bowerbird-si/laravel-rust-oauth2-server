//! Laravel for Rust adapter for [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server) 9.5.0.
//!
//! Register [`OAuth2ServerServiceProvider`] with your repository trait implementations to wire
//! [`AuthorizationServer`], [`ResourceServer`], and the Laravel HTTP middleware into an application.
//!
//! ```
//! assert_eq!(laravel_rust_oauth2_server::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod http;
mod middleware;
mod provider;

pub use laravel_rust_oauth2_server_core as core;

pub use crate::config::OAuth2ServerConfig;
pub use crate::core::{
    AccessToken, AccessTokenClaims, AccessTokenRepository, AuthCode, AuthCodeGrant, AuthCodeRepository,
    AuthorizationRequest, AuthorizationServer, AuthorizationServerMiddleware, AuthorizationValidator,
    BasicAuthCredentials, BearerTokenResponse, BearerTokenValidator, Client, ClientCredentialsGrant,
    ClientRepository, ClientSecret, Clock, CodeChallengeVerifier, CryptoError, DEFAULT_ACCESS_TOKEN_TTL_SECS,
    DEFAULT_REFRESH_TOKEN_TTL_SECS, DEFAULT_USER_CODE_LENGTH, DEVICE_CODE_GRANT_IDENTIFIER,
    DefaultRedirectUriValidator, DefuseKey, DeviceCode, DeviceCodeGrant, DeviceCodeRepository,
    DeviceCodeResponse, EVENT_ACCESS_TOKEN_ISSUED, EVENT_CLIENT_AUTHENTICATION_FAILED,
    EVENT_REFRESH_TOKEN_CLIENT_FAILED, EVENT_REFRESH_TOKEN_ISSUED, EVENT_USER_AUTHENTICATION_FAILED,
    EncryptionKey, EventEmitter, EventListener, ExtraParamsProvider, FixedClock, GrantContext, GrantType,
    ImplicitGrant, InMemoryAccessTokenRepository, InMemoryAuthCodeRepository, InMemoryClientRepository,
    InMemoryDeviceCodeRepository, InMemoryRefreshTokenRepository, InMemoryScopeRepository,
    InMemoryUserRepository, LifetimeBounds, MAX_CIPHERTEXT_HEX_LEN, MAX_JSON_BYTES, MAX_JSON_DEPTH,
    MAX_JWT_BYTES, MAX_LEEWAY_SECS, MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS, MAX_RSA_BITS, MIN_RSA_BITS,
    OAuthEvent, OAuthRequest, OAuthRequestAttributes, OAuthResponse, OAuthServerError, PasswordGrant,
    PlainVerifier, PrivateKey, PublicKey, RedirectResponse, RedirectUriValidator, RefreshToken,
    RefreshTokenGrant, RefreshTokenRepository, RepoFuture, RepositoryError, ResourceServer,
    ResourceServerMiddleware, S256Verifier, Scope, ScopeRepository, StrictJsonError, SystemClock, User,
    UserRepository,
};
pub use crate::http::{OAuthTokenAttributes, error_to_response, from_oauth_response, to_oauth_request};
pub use crate::middleware::{
    LaravelAuthorizationServerMiddleware, LaravelResourceServerMiddleware, RequireScopes,
};
pub use crate::provider::OAuth2ServerServiceProvider;

/// Returns the crate version.
///
/// ```
/// assert!(!laravel_rust_oauth2_server::version().is_empty());
/// ```
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
