//! OAuth 2.0 grant types matching PHP's `League\OAuth2\Server\Grant\*`.

mod auth_code;
mod client_credentials;
mod device_code;
mod implicit;
mod password;
mod refresh_token;

use std::sync::Arc;
use std::time::Duration;

pub use auth_code::AuthCodeGrant;
pub use client_credentials::ClientCredentialsGrant;
pub use device_code::{DEFAULT_USER_CODE_LENGTH, DEVICE_CODE_GRANT_IDENTIFIER, DeviceCodeGrant};
pub use implicit::ImplicitGrant;
pub use password::PasswordGrant;
pub use refresh_token::RefreshTokenGrant;

use crate::clock::Clock;
use crate::crypt_key::PrivateKey;
use crate::defuse::{EncryptionKey, hex_encode};
use crate::entities::{AccessToken, AuthorizationRequest, Client, RefreshToken, Scope};
use crate::error::{CryptoError, OAuthServerError, RepositoryError};
use crate::events::{EventEmitter, OAuthEvent};
use crate::http::{OAuthRequest, OAuthResponse, parse_basic_auth};
use crate::jwt::{AccessTokenClaims, sign_access_token};
use crate::repositories::{
    AccessTokenRepository, ClientRepository, RefreshTokenRepository, RepoFuture, ScopeRepository,
};
use crate::response::{BearerTokenResponse, DeviceCodeResponse, ExtraParamsProvider, RedirectResponse};
use crate::validators::{DefaultRedirectUriValidator, RedirectUriValidator};

/// Maximum random identifier generation attempts on unique constraint violation.
///
/// Mirrors PHP `AbstractGrant::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS`.
pub const MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS: usize = 10;

/// Default access token TTL (`PT1H` = 3600 seconds), matching PHP `AuthorizationServer::enableGrantType`.
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3600;

/// Default refresh token TTL (`P1M` = 30 days = 2,592,000 seconds).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;

/// Upper bounds for token and code lifetimes to prevent unbounded or overflowing credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LifetimeBounds {
    /// Maximum allowed authorization code lifetime in seconds (default: 600 = 10 minutes).
    pub max_auth_code_ttl_secs: u64,
    /// Maximum allowed device code lifetime in seconds (default: 1800 = 30 minutes).
    pub max_device_code_ttl_secs: u64,
    /// Maximum allowed access token lifetime in seconds (default: 86400 = 24 hours).
    pub max_access_token_ttl_secs: u64,
    /// Maximum allowed refresh token lifetime in seconds (default: 31536000 = 365 days).
    pub max_refresh_token_ttl_secs: u64,
}

impl Default for LifetimeBounds {
    fn default() -> Self {
        Self {
            max_auth_code_ttl_secs: 600,
            max_device_code_ttl_secs: 1800,
            max_access_token_ttl_secs: 86_400,
            max_refresh_token_ttl_secs: 31_536_000,
        }
    }
}

impl LifetimeBounds {
    /// Validates that `ttl` is between 1 second and `max_secs` (inclusive).
    pub fn validate(ttl: Duration, max_secs: u64, label: &'static str) -> Result<u64, CryptoError> {
        let secs = ttl.as_secs();
        if secs == 0 || secs > max_secs {
            return Err(CryptoError::InvalidLifetime(label));
        }
        Ok(secs)
    }
}

/// Shared execution context injected into grants by [`crate::AuthorizationServer`].
pub struct GrantContext {
    /// Client repository.
    pub clients: Arc<dyn ClientRepository>,
    /// Access token repository.
    pub access_tokens: Arc<dyn AccessTokenRepository>,
    /// Scope repository.
    pub scopes: Arc<dyn ScopeRepository>,
    /// RSA private signing key.
    pub private_key: PrivateKey,
    /// Defuse v2 encryption key for auth codes and refresh tokens.
    pub encryption_key: EncryptionKey,
    /// Default space-delimited scope string.
    pub default_scope: String,
    /// Whether refresh rotation revokes the previous refresh token (default: `true`).
    pub revoke_refresh_tokens: bool,
    /// Lifecycle event emitter.
    pub emitter: EventEmitter,
    /// Wall clock.
    pub clock: Arc<dyn Clock>,
    /// Optional hook for extra Bearer token response parameters.
    pub extra_params: Option<Arc<dyn ExtraParamsProvider>>,
    /// Configured lifetime bounds.
    pub lifetime_bounds: LifetimeBounds,
}

/// Trait implemented by every OAuth 2.0 grant type, matching PHP's `GrantTypeInterface`.
pub trait GrantType: Send + Sync {
    /// Validate grant-specific lifetimes before registration.
    fn validate_lifetimes(&self, _bounds: LifetimeBounds) -> Result<(), CryptoError> {
        Ok(())
    }

    /// Returns the OAuth 2.0 grant identifier (e.g. `"authorization_code"`, `"client_credentials"`).
    fn identifier(&self) -> &'static str;

    /// Reports whether this grant handles a token endpoint request (`grant_type`).
    fn can_respond_to_access_token_request(&self, request: &OAuthRequest) -> bool {
        request
            .body_params()
            .get("grant_type")
            .is_some_and(|gt| gt == self.identifier())
    }

    /// Handles a token endpoint request.
    fn respond_to_access_token_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        access_token_ttl: Duration,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<OAuthResponse, OAuthServerError>> {
        let _ = (request, access_token_ttl, ctx);
        Box::pin(async { Err(OAuthServerError::unsupported_grant_type()) })
    }

    /// Reports whether this grant handles an authorization endpoint request (`response_type`).
    fn can_respond_to_authorization_request(&self, _request: &OAuthRequest) -> bool {
        false
    }

    /// Validates an authorization endpoint request.
    fn validate_authorization_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<AuthorizationRequest, OAuthServerError>> {
        let _ = (request, ctx);
        Box::pin(async { Err(OAuthServerError::unsupported_grant_type()) })
    }

    /// Completes a validated authorization request after user approval or denial.
    fn complete_authorization_request<'a>(
        &'a self,
        auth_request: &'a AuthorizationRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<RedirectResponse, OAuthServerError>> {
        let _ = (auth_request, ctx);
        Box::pin(async { Err(OAuthServerError::unsupported_grant_type()) })
    }

    /// Reports whether this grant handles a device authorization request (RFC 8628).
    fn can_respond_to_device_authorization_request(&self, _request: &OAuthRequest) -> bool {
        false
    }

    /// Handles a device authorization endpoint request (RFC 8628).
    fn respond_to_device_authorization_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<DeviceCodeResponse, OAuthServerError>> {
        let _ = (request, ctx);
        Box::pin(async { Err(OAuthServerError::unsupported_grant_type()) })
    }

    /// Completes user approval or denial of a pending device authorization code.
    fn complete_device_authorization_request<'a>(
        &'a self,
        device_code: &'a str,
        user_id: &'a str,
        user_approved: bool,
        now: i64,
    ) -> RepoFuture<'a, Result<(), OAuthServerError>> {
        let _ = (device_code, user_id, user_approved, now);
        Box::pin(async { Err(OAuthServerError::unsupported_grant_type()) })
    }
}

// ---------------------------------------------------------------------------
// Shared grant helpers (mirroring PHP AbstractGrant)
// ---------------------------------------------------------------------------

pub(crate) fn generate_unique_identifier(byte_len: usize) -> Result<String, OAuthServerError> {
    if byte_len == 0 {
        return Err(OAuthServerError::server_error(
            "Token identifier length must be positive",
        ));
    }
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes)
        .map_err(|_| OAuthServerError::server_error("Could not generate a random string"))?;
    Ok(hex_encode(&bytes))
}

pub(crate) fn add_ttl(now_unix: i64, ttl: Duration) -> Result<i64, OAuthServerError> {
    let secs =
        i64::try_from(ttl.as_secs()).map_err(|_| OAuthServerError::server_error("Token TTL overflow"))?;
    now_unix
        .checked_add(secs)
        .ok_or_else(|| OAuthServerError::server_error("Token expiry timestamp overflow"))
}

pub(crate) async fn get_client_entity_or_fail(
    client_id: &str,
    grant_id: &str,
    request: &OAuthRequest,
    ctx: &GrantContext,
) -> Result<Client, OAuthServerError> {
    let client = ctx
        .clients
        .get_client_entity(client_id)
        .await
        .map_err(map_repo_err)?;

    let Some(client) = client else {
        ctx.emitter.emit(OAuthEvent::ClientAuthenticationFailed {
            request: request.clone(),
        });
        return Err(OAuthServerError::invalid_client(request));
    };

    if !client.supports_grant_type(grant_id) {
        return Err(OAuthServerError::unauthorized_client(None));
    }

    Ok(client)
}

pub(crate) async fn validate_client(
    request: &OAuthRequest,
    grant_id: &str,
    ctx: &GrantContext,
) -> Result<Client, OAuthServerError> {
    let basic = parse_basic_auth(request);
    let basic_user = basic.as_ref().map(|b| b.username.as_str());
    let basic_pass = basic.as_ref().map(|b| b.password.as_str());

    let client_id = request
        .body_param("client_id")
        .or(basic_user)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_request("client_id", None))?;

    let client_secret = request.body_param("client_secret").or(basic_pass).unwrap_or("");

    let client = get_client_entity_or_fail(client_id, grant_id, request, ctx).await?;

    if client.is_confidential {
        if client_secret.is_empty() {
            return Err(OAuthServerError::invalid_request("client_secret", None));
        }

        let valid = ctx
            .clients
            .validate_client(client_id, Some(client_secret), Some(grant_id))
            .await
            .map_err(map_repo_err)?;

        if !valid {
            ctx.emitter.emit(OAuthEvent::ClientAuthenticationFailed {
                request: request.clone(),
            });
            return Err(OAuthServerError::invalid_client(request));
        }
    }

    Ok(client)
}

pub(crate) fn validate_redirect_uri(
    redirect_uri: &str,
    client: &Client,
    request: &OAuthRequest,
    ctx: &GrantContext,
) -> Result<(), OAuthServerError> {
    let validator = DefaultRedirectUriValidator::new(client.redirect_uris.clone());
    if !validator.validate_redirect_uri(redirect_uri) {
        ctx.emitter.emit(OAuthEvent::ClientAuthenticationFailed {
            request: request.clone(),
        });
        return Err(OAuthServerError::invalid_client(request));
    }
    Ok(())
}

pub(crate) fn split_scope_string(scopes: &str) -> Vec<&str> {
    scopes.trim().split(' ').filter(|s| !s.is_empty()).collect()
}

pub(crate) async fn validate_scopes(
    scope_ids: &[&str],
    redirect_uri: Option<String>,
    ctx: &GrantContext,
) -> Result<Vec<Scope>, OAuthServerError> {
    let mut valid = Vec::with_capacity(scope_ids.len());
    let mut seen = std::collections::HashSet::new();
    for &item in scope_ids {
        if !seen.insert(item) {
            continue;
        }
        let found = ctx
            .scopes
            .get_scope_entity_by_identifier(item)
            .await
            .map_err(map_repo_err)?;
        let Some(scope) = found else {
            return Err(OAuthServerError::invalid_scope(item, redirect_uri));
        };
        valid.push(scope);
    }
    Ok(valid)
}

pub(crate) async fn issue_access_token(
    access_token_ttl: Duration,
    client: &Client,
    user_id: Option<&str>,
    scopes: Vec<Scope>,
    ctx: &GrantContext,
) -> Result<AccessToken, OAuthServerError> {
    let now = ctx.clock.now_unix();
    let expires_at = add_ttl(now, access_token_ttl)?;
    let scope_strings: Vec<String> = scopes.iter().map(|s| s.id.clone()).collect();
    let subject = user_id.unwrap_or(&client.id).to_owned();

    for attempt in 0..MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
        let id = generate_unique_identifier(40)?;
        let claims = AccessTokenClaims {
            aud: client.id.clone(),
            jti: id.clone(),
            iat: now,
            nbf: now,
            exp: Some(expires_at),
            sub: subject.clone(),
            scopes: scope_strings.clone(),
        };
        let jwt = sign_access_token(&ctx.private_key, &claims)?;

        let token = AccessToken {
            id,
            client: client.clone(),
            user_id: user_id.map(ToOwned::to_owned),
            scopes: scopes.clone(),
            expires_at,
            jwt,
        };

        match ctx.access_tokens.persist_new_access_token(&token).await {
            Ok(()) => return Ok(token),
            Err(RepositoryError::UniqueConstraintViolation) => {
                if attempt + 1 == MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
                    return Err(OAuthServerError::unique_token_identifier_constraint_violation());
                }
            }
            Err(e) => return Err(map_repo_err(e)),
        }
    }

    Err(OAuthServerError::unique_token_identifier_constraint_violation())
}

pub(crate) async fn issue_refresh_token(
    access_token: &AccessToken,
    refresh_token_ttl: Duration,
    refresh_repo: &Arc<dyn RefreshTokenRepository>,
    ctx: &GrantContext,
) -> Result<Option<RefreshToken>, OAuthServerError> {
    if !access_token.client.supports_grant_type("refresh_token") {
        return Ok(None);
    }
    if !refresh_repo.issues_refresh_tokens() {
        return Ok(None);
    }

    let now = ctx.clock.now_unix();
    let expires_at = add_ttl(now, refresh_token_ttl)?;

    for attempt in 0..MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
        let id = generate_unique_identifier(40)?;
        let refresh = RefreshToken {
            id,
            access_token_id: access_token.id.clone(),
            client_id: access_token.client.id.clone(),
            user_id: access_token.user_id.clone(),
            scopes: access_token.scope_ids(),
            expires_at,
        };

        match refresh_repo.persist_new_refresh_token(&refresh).await {
            Ok(()) => return Ok(Some(refresh)),
            Err(RepositoryError::UniqueConstraintViolation) => {
                if attempt + 1 == MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
                    return Err(OAuthServerError::unique_token_identifier_constraint_violation());
                }
            }
            Err(e) => return Err(map_repo_err(e)),
        }
    }

    Err(OAuthServerError::unique_token_identifier_constraint_violation())
}

pub(crate) async fn render_bearer_response(
    access_token: AccessToken,
    refresh_token: Option<RefreshToken>,
    ctx: &GrantContext,
) -> Result<OAuthResponse, OAuthServerError> {
    let extra_params = ctx
        .extra_params
        .as_ref()
        .map(|provider| provider.extra_params(&access_token))
        .unwrap_or_default();

    let resp = BearerTokenResponse {
        access_token,
        refresh_token,
        extra_params,
    };
    let now = ctx.clock.now_unix();
    ctx.encryption_key
        .run(move |key| Ok(resp.to_http_response(key, now)))
        .await
        .map_err(|_| OAuthServerError::server_error("Response encoding failed"))?
}

pub(crate) fn map_repo_err(err: RepositoryError) -> OAuthServerError {
    match err {
        RepositoryError::UniqueConstraintViolation => {
            OAuthServerError::unique_token_identifier_constraint_violation()
        }
        RepositoryError::Storage(_) => OAuthServerError::server_error("repository storage operation failed"),
    }
}

async fn revoke_pair(
    repo: &dyn RefreshTokenRepository,
    ctx: &GrantContext,
    pair: &crate::IssuedTokenPair,
) -> Result<(), OAuthServerError> {
    if let Some(id) = &pair.1 {
        repo.revoke_refresh_token(id).await.map_err(map_repo_err)?;
    }
    ctx.access_tokens
        .revoke_access_token(&pair.0)
        .await
        .map_err(map_repo_err)
}
async fn close_family(
    repo: &dyn RefreshTokenRepository,
    ctx: &GrantContext,
    family: &str,
) -> Result<(), OAuthServerError> {
    for pair in repo.close_family(family).await.map_err(map_repo_err)? {
        revoke_pair(repo, ctx, &pair).await?;
    }
    Ok(())
}
async fn track_pair(
    repo: &dyn RefreshTokenRepository,
    ctx: &GrantContext,
    family: &str,
    access: &AccessToken,
    refresh: Option<&RefreshToken>,
) -> Result<(), OAuthServerError> {
    let pair = (access.id.clone(), refresh.map(|t| t.id.clone()));
    let result = repo.record_issued_tokens(family, pair.clone()).await;
    if matches!(result, Ok(true)) {
        return Ok(());
    }
    revoke_pair(repo, ctx, &pair).await?;
    result.map_err(map_repo_err)?;
    Err(OAuthServerError::invalid_grant("Token family has been revoked"))
}
