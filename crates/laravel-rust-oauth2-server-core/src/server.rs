//! `AuthorizationServer`, `ResourceServer`, `BearerTokenValidator`, and PSR-7-style middleware.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::clock::{Clock, SystemClock};
use crate::crypt_key::{PrivateKey, PublicKey};
use crate::defuse::EncryptionKey;
use crate::entities::AuthorizationRequest;
use crate::error::{CryptoError, OAuthServerError};
use crate::events::EventEmitter;
use crate::grants::{
    DEFAULT_ACCESS_TOKEN_TTL_SECS, DEVICE_CODE_GRANT_IDENTIFIER, GrantContext, GrantType, LifetimeBounds,
    map_repo_err,
};
use crate::http::{OAuthRequest, OAuthRequestAttributes, OAuthResponse, parse_bearer_token};
use crate::jwt::{MAX_LEEWAY_SECS, verify_access_token};
use crate::repositories::{AccessTokenRepository, ClientRepository, RepoFuture, ScopeRepository};
use crate::response::ExtraParamsProvider;

/// OAuth 2.0 authorization server corresponding to PHP's `League\OAuth2\Server\AuthorizationServer`.
pub struct AuthorizationServer {
    ctx: GrantContext,
    grants: Vec<(Arc<dyn GrantType>, Duration)>,
}

impl std::fmt::Debug for AuthorizationServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let grant_ids: Vec<&str> = self.grants.iter().map(|(g, _)| g.identifier()).collect();
        f.debug_struct("AuthorizationServer")
            .field("grants", &grant_ids)
            .field("default_scope", &self.ctx.default_scope)
            .field("revoke_refresh_tokens", &self.ctx.revoke_refresh_tokens)
            .finish()
    }
}

impl AuthorizationServer {
    /// Creates a new authorization server with required repositories, RSA private key, and Defuse encryption key.
    ///
    /// Mirrors PHP `new AuthorizationServer($clientRepo, $accessTokenRepo, $scopeRepo, $privateKey, $encryptionKey)`.
    #[must_use]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        access_tokens: Arc<dyn AccessTokenRepository>,
        scopes: Arc<dyn ScopeRepository>,
        private_key: PrivateKey,
        encryption_key: EncryptionKey,
    ) -> Self {
        Self {
            ctx: GrantContext {
                clients,
                access_tokens,
                scopes,
                private_key,
                encryption_key,
                default_scope: String::new(),
                revoke_refresh_tokens: true,
                emitter: EventEmitter::new(),
                clock: Arc::new(SystemClock),
                extra_params: None,
                lifetime_bounds: LifetimeBounds::default(),
            },
            grants: Vec::new(),
        }
    }

    /// Sets the default space-delimited scope string when requests omit `scope`.
    ///
    /// Mirrors PHP `AuthorizationServer::setDefaultScope(string)`.
    pub fn set_default_scope(&mut self, default_scope: impl Into<String>) {
        self.ctx.default_scope = default_scope.into();
    }

    /// Configures whether refresh token rotation revokes the previous refresh token (default: `true`).
    ///
    /// Mirrors PHP `AuthorizationServer::revokeRefreshTokens(bool)`.
    pub fn set_revoke_refresh_tokens(&mut self, revoke: bool) {
        self.ctx.revoke_refresh_tokens = revoke;
    }

    /// Injects a custom wall clock (useful for deterministic testing).
    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.ctx.clock = clock;
    }

    /// Configures a hook adding extra fields to [`crate::BearerTokenResponse`] payloads.
    pub fn set_extra_params_provider(&mut self, provider: Arc<dyn ExtraParamsProvider>) {
        self.ctx.extra_params = Some(provider);
    }

    /// Overrides the upper lifetime bounds enforced when enabling grants.
    pub fn set_lifetime_bounds(&mut self, bounds: LifetimeBounds) {
        self.ctx.lifetime_bounds = bounds;
    }

    /// Returns the server's lifecycle event emitter.
    ///
    /// Mirrors PHP `AuthorizationServer::getEmitter()`.
    #[must_use]
    pub fn emitter(&self) -> &EventEmitter {
        &self.ctx.emitter
    }

    /// Enables a grant type with an optional per-grant access token TTL (default: `PT1H` = 3600s).
    ///
    /// Mirrors PHP `AuthorizationServer::enableGrantType($grantType, $accessTokenTTL)`.
    pub fn enable_grant_type(
        &mut self,
        grant: impl GrantType + 'static,
        access_token_ttl: Option<Duration>,
    ) -> Result<(), CryptoError> {
        let ttl = access_token_ttl.unwrap_or(Duration::from_secs(DEFAULT_ACCESS_TOKEN_TTL_SECS));
        LifetimeBounds::validate(
            ttl,
            self.ctx.lifetime_bounds.max_access_token_ttl_secs,
            "access_token_ttl",
        )?;

        grant.validate_lifetimes(self.ctx.lifetime_bounds)?;
        let grant_arc: Arc<dyn GrantType> = Arc::new(grant);
        let id = grant_arc.identifier();
        if let Some(existing) = self.grants.iter_mut().find(|(g, _)| g.identifier() == id) {
            *existing = (grant_arc, ttl);
        } else {
            self.grants.push((grant_arc, ttl));
        }
        Ok(())
    }

    /// Validates an incoming OAuth 2.0 authorization request (`GET /oauth/authorize`).
    ///
    /// Mirrors PHP `AuthorizationServer::validateAuthorizationRequest($request)`.
    pub async fn validate_authorization_request(
        &self,
        request: &OAuthRequest,
    ) -> Result<AuthorizationRequest, OAuthServerError> {
        if !request.has_query_param("response_type") {
            return Err(OAuthServerError::invalid_request("response_type", None));
        }

        for (grant, _) in &self.grants {
            if grant.can_respond_to_authorization_request(request) {
                return grant.validate_authorization_request(request, &self.ctx).await;
            }
        }

        Err(OAuthServerError::unsupported_grant_type())
    }

    /// Completes a validated authorization request after user approval or denial.
    ///
    /// Mirrors PHP `AuthorizationServer::completeAuthorizationRequest($authRequest, $response)`.
    pub async fn complete_authorization_request(
        &self,
        auth_request: &AuthorizationRequest,
    ) -> Result<OAuthResponse, OAuthServerError> {
        let (grant, _) = self
            .grants
            .iter()
            .find(|(g, _)| g.identifier() == auth_request.grant_type_id)
            .ok_or_else(OAuthServerError::unsupported_grant_type)?;

        let redirect = grant
            .complete_authorization_request(auth_request, &self.ctx)
            .await?;
        Ok(redirect.to_http_response())
    }

    /// Handles an incoming OAuth 2.0 token endpoint request (`POST /oauth/token`).
    ///
    /// Mirrors PHP `AuthorizationServer::respondToAccessTokenRequest($request, $response)`.
    pub async fn respond_to_access_token_request(
        &self,
        request: &OAuthRequest,
    ) -> Result<OAuthResponse, OAuthServerError> {
        for (grant, ttl) in &self.grants {
            if grant.can_respond_to_access_token_request(request) {
                return grant
                    .respond_to_access_token_request(request, *ttl, &self.ctx)
                    .await;
            }
        }

        Err(OAuthServerError::unsupported_grant_type())
    }

    /// Handles an RFC 8628 device authorization request (`POST /oauth/device`).
    ///
    /// Mirrors PHP `AuthorizationServer::respondToDeviceAuthorizationRequest($request, $response)`.
    pub async fn respond_to_device_authorization_request(
        &self,
        request: &OAuthRequest,
    ) -> Result<OAuthResponse, OAuthServerError> {
        for (grant, _) in &self.grants {
            if grant.can_respond_to_device_authorization_request(request) {
                let dc_resp = grant
                    .respond_to_device_authorization_request(request, &self.ctx)
                    .await?;
                return dc_resp.to_http_response(self.ctx.clock.now_unix());
            }
        }

        Err(OAuthServerError::unsupported_grant_type())
    }

    /// Records user approval or denial for a pending RFC 8628 device code.
    ///
    /// Mirrors PHP `AuthorizationServer::completeDeviceAuthorizationRequest($deviceCode, $userId, $userApproved)`.
    pub async fn complete_device_authorization_request(
        &self,
        device_code: &str,
        user_id: &str,
        user_approved: bool,
    ) -> Result<(), OAuthServerError> {
        let (grant, _) = self
            .grants
            .iter()
            .find(|(g, _)| g.identifier() == DEVICE_CODE_GRANT_IDENTIFIER)
            .ok_or_else(OAuthServerError::unsupported_grant_type)?;

        grant
            .complete_device_authorization_request(
                device_code,
                user_id,
                user_approved,
                self.ctx.clock.now_unix(),
            )
            .await
    }
}

/// Trait matching PHP's `AuthorizationValidators\AuthorizationValidatorInterface`.
pub trait AuthorizationValidator: Send + Sync {
    /// Validates an incoming request and returns a request enriched with [`OAuthRequestAttributes`].
    fn validate_authorization<'a>(
        &'a self,
        request: &'a OAuthRequest,
    ) -> RepoFuture<'a, Result<OAuthRequest, OAuthServerError>>;
}

/// RS256 Bearer JWT validator matching PHP's `AuthorizationValidators\BearerTokenValidator`.
pub struct BearerTokenValidator {
    access_tokens: Arc<dyn AccessTokenRepository>,
    public_key: PublicKey,
    leeway_secs: u64,
    require_exp: bool,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BearerTokenValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerTokenValidator")
            .field("leeway_secs", &self.leeway_secs)
            .field("require_exp", &self.require_exp)
            .finish()
    }
}

impl BearerTokenValidator {
    /// Creates a new RS256 Bearer token validator (requires `exp` by default).
    #[must_use]
    pub fn new(access_tokens: Arc<dyn AccessTokenRepository>, public_key: PublicKey) -> Self {
        Self {
            access_tokens,
            public_key,
            leeway_secs: 0,
            require_exp: true,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets clock-skew leeway in seconds (clamped to [`MAX_LEEWAY_SECS`]).
    ///
    /// Mirrors PHP `BearerTokenValidator`'s `$jwtValidAtDateLeeway`.
    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway_secs = leeway.as_secs().min(MAX_LEEWAY_SECS);
        self
    }

    /// Opts into accepting legacy tokens without an `exp` claim (mirrors PHP `LooseValidAt`).
    ///
    /// Defaults to `false` (requiring `exp`) for security.
    #[must_use]
    pub const fn allow_tokens_without_exp(mut self, allow: bool) -> Self {
        self.require_exp = !allow;
        self
    }

    /// Injects a deterministic wall clock for testing.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl AuthorizationValidator for BearerTokenValidator {
    fn validate_authorization<'a>(
        &'a self,
        request: &'a OAuthRequest,
    ) -> RepoFuture<'a, Result<OAuthRequest, OAuthServerError>> {
        Box::pin(async move {
            let Some(header) = request.first_header("authorization") else {
                return Err(OAuthServerError::access_denied(
                    Some("Missing \"Authorization\" header"),
                    None,
                ));
            };

            let Some(jwt) = parse_bearer_token(header) else {
                return Err(OAuthServerError::access_denied(
                    Some("Missing \"Bearer\" token"),
                    None,
                ));
            };

            let claims = verify_access_token(
                &self.public_key,
                &jwt,
                self.clock.now_unix(),
                self.leeway_secs,
                self.require_exp,
            )?;

            if self
                .access_tokens
                .is_access_token_revoked(&claims.jti)
                .await
                .map_err(map_repo_err)?
            {
                return Err(OAuthServerError::access_denied(
                    Some("Access token has been revoked"),
                    None,
                ));
            }

            let attrs = OAuthRequestAttributes {
                access_token_id: claims.jti,
                client_id: claims.aud,
                user_id: claims.sub,
                scopes: claims.scopes,
            };

            Ok(request.clone().with_oauth_attributes(attrs))
        })
    }
}

/// OAuth 2.0 resource server corresponding to PHP's `League\OAuth2\Server\ResourceServer`.
pub struct ResourceServer {
    validator: Arc<dyn AuthorizationValidator>,
}

impl std::fmt::Debug for ResourceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceServer").finish()
    }
}

impl ResourceServer {
    /// Creates a resource server backed by [`BearerTokenValidator`].
    ///
    /// Mirrors PHP `new ResourceServer($accessTokenRepository, $publicKey)`.
    #[must_use]
    pub fn new(access_tokens: Arc<dyn AccessTokenRepository>, public_key: PublicKey) -> Self {
        Self {
            validator: Arc::new(BearerTokenValidator::new(access_tokens, public_key)),
        }
    }

    /// Creates a resource server with a custom [`AuthorizationValidator`].
    #[must_use]
    pub fn with_validator(validator: Arc<dyn AuthorizationValidator>) -> Self {
        Self { validator }
    }

    /// Validates an authenticated incoming request and attaches `oauth_*` attributes.
    ///
    /// Mirrors PHP `ResourceServer::validateAuthenticatedRequest($request)`.
    pub async fn validate_authenticated_request(
        &self,
        request: &OAuthRequest,
    ) -> Result<OAuthRequest, OAuthServerError> {
        self.validator.validate_authorization(request).await
    }
}

/// Framework-free PSR-7-style middleware matching PHP's `Middleware\AuthorizationServerMiddleware`.
pub struct AuthorizationServerMiddleware {
    server: Arc<AuthorizationServer>,
}

impl AuthorizationServerMiddleware {
    /// Creates token endpoint middleware wrapping `server`.
    #[must_use]
    pub const fn new(server: Arc<AuthorizationServer>) -> Self {
        Self { server }
    }

    /// Processes a token request and invokes `next(request, response)` on success, or returns
    /// the rendered [`OAuthServerError`] HTTP response on failure.
    pub async fn handle<F, Fut>(&self, request: OAuthRequest, next: F) -> OAuthResponse
    where
        F: FnOnce(OAuthRequest, OAuthResponse) -> Fut,
        Fut: Future<Output = OAuthResponse>,
    {
        match self.server.respond_to_access_token_request(&request).await {
            Ok(response) => next(request, response).await,
            Err(err) => err.to_http_response(false),
        }
    }
}

/// Framework-free PSR-7-style middleware matching PHP's `Middleware\ResourceServerMiddleware`.
pub struct ResourceServerMiddleware {
    server: Arc<ResourceServer>,
}

impl ResourceServerMiddleware {
    /// Creates resource server middleware wrapping `server`.
    #[must_use]
    pub const fn new(server: Arc<ResourceServer>) -> Self {
        Self { server }
    }

    /// Validates the Bearer token, attaches [`OAuthRequestAttributes`], and invokes `next(validated_request)`,
    /// or returns the rendered 401 [`OAuthServerError`] JSON response on failure.
    pub async fn handle<F, Fut>(&self, request: OAuthRequest, next: F) -> OAuthResponse
    where
        F: FnOnce(OAuthRequest) -> Fut,
        Fut: Future<Output = OAuthResponse>,
    {
        match self.server.validate_authenticated_request(&request).await {
            Ok(validated) => next(validated).await,
            Err(err) => err.to_http_response(false),
        }
    }
}
