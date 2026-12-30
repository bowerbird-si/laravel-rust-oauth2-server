//! Framework-free OAuth 2.0 authorization and resource server core, porting
//! [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server) 9.5.0.
//!
//! Supports:
//! - Authorization Code + PKCE (RFC 7636) with single-use replay detection
//! - Client Credentials (RFC 6749 §4.4)
//! - Refresh Token with rotation and scope narrowing (RFC 6749 §6)
//! - Device Authorization Grant (RFC 8628) with polling rate limits
//! - Legacy Password and Implicit grants (opt-in only, discouraged per OAuth 2.1)
//! - RS256 JWT access token issuance and `ResourceServer` / `BearerTokenValidator`
//! - Pure-Rust `defuse/php-encryption` v2 ciphertext compatibility for PHP migrations
//! - ORM-agnostic async repository traits and lifecycle events
//!
//! ```
//! use laravel_rust_oauth2_server_core::validators::{CodeChallengeVerifier, S256Verifier};
//!
//! assert!(S256Verifier.verify_code_challenge(
//!     "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
//!     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
//! ));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod clock;
pub mod crypt_key;
pub mod defuse;
pub mod entities;
pub mod error;
pub mod events;
pub mod grants;
pub mod http;
pub mod json;
pub mod jwt;
pub mod repositories;
pub mod response;
pub mod server;
pub mod validators;

pub use clock::{Clock, FixedClock, SystemClock};
pub use crypt_key::{MAX_RSA_BITS, MIN_RSA_BITS, PrivateKey, PublicKey};
pub use defuse::{DefuseKey, EncryptionKey, MAX_CIPHERTEXT_HEX_LEN};
pub use entities::{
    AccessToken, AuthCode, AuthorizationRequest, Client, ClientSecret, DeviceCode, RefreshToken, Scope, User,
};
pub use error::{CryptoError, OAuthServerError, RepositoryError};
pub use events::{
    EVENT_ACCESS_TOKEN_ISSUED, EVENT_CLIENT_AUTHENTICATION_FAILED, EVENT_REFRESH_TOKEN_CLIENT_FAILED,
    EVENT_REFRESH_TOKEN_ISSUED, EVENT_USER_AUTHENTICATION_FAILED, EventEmitter, EventListener, OAuthEvent,
};
pub use grants::{
    AuthCodeGrant, ClientCredentialsGrant, DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS,
    DEFAULT_USER_CODE_LENGTH, DEVICE_CODE_GRANT_IDENTIFIER, DeviceCodeGrant, GrantContext, GrantType,
    ImplicitGrant, LifetimeBounds, MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS, PasswordGrant, RefreshTokenGrant,
};
pub use http::{
    BasicAuthCredentials, OAuthRequest, OAuthRequestAttributes, OAuthResponse, build_query_string,
    make_redirect_uri, parse_basic_auth, parse_bearer_token,
};
pub use json::{MAX_JSON_BYTES, MAX_JSON_DEPTH, StrictJsonError, parse_strict_json};
pub use jwt::{AccessTokenClaims, MAX_JWT_BYTES, MAX_LEEWAY_SECS, sign_access_token, verify_access_token};
pub use repositories::{
    AccessTokenRepository, AuthCodeRepository, ClientRepository, DeviceCodeRepository,
    InMemoryAccessTokenRepository, InMemoryAuthCodeRepository, InMemoryClientRepository,
    InMemoryDeviceCodeRepository, InMemoryRefreshTokenRepository, InMemoryScopeRepository,
    InMemoryUserRepository, IssuedTokenPair, RefreshTokenRepository, RepoFuture, ScopeRepository,
    UserRepository,
};
pub use response::{BearerTokenResponse, DeviceCodeResponse, ExtraParamsProvider, RedirectResponse};
pub use server::{
    AuthorizationServer, AuthorizationServerMiddleware, AuthorizationValidator, BearerTokenValidator,
    ResourceServer, ResourceServerMiddleware,
};
pub use validators::{
    CodeChallengeVerifier, DefaultRedirectUriValidator, PlainVerifier, RedirectUriValidator, S256Verifier,
    is_valid_pkce_token,
};
