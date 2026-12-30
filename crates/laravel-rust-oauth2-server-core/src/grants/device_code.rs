//! RFC 8628 Device Authorization Grant matching PHP's `Grant\DeviceCodeGrant`.

use std::sync::Arc;
use std::time::Duration;

use crate::entities::{Client, DeviceCode, Scope};
use crate::error::{CryptoError, OAuthServerError, RepositoryError};
use crate::events::OAuthEvent;
use crate::grants::{
    DEFAULT_REFRESH_TOKEN_TTL_SECS, GrantContext, GrantType, LifetimeBounds,
    MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS, add_ttl, generate_unique_identifier, get_client_entity_or_fail,
    issue_access_token, issue_refresh_token, map_repo_err, render_bearer_response, split_scope_string,
    validate_client, validate_scopes,
};
use crate::http::{OAuthRequest, OAuthResponse};
use crate::repositories::{DeviceCodeRepository, RefreshTokenRepository, RepoFuture};
use crate::response::DeviceCodeResponse;

/// RFC 8628 Section 6.1 unambiguous uppercase consonant alphabet (20 characters).
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Default user code length matching PHP `DeviceCodeGrant::generateUserCode(int $length = 8)`.
pub const DEFAULT_USER_CODE_LENGTH: usize = 8;

/// OAuth 2.0 Device Authorization Grant identifier (`urn:ietf:params:oauth:grant-type:device_code`).
pub const DEVICE_CODE_GRANT_IDENTIFIER: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// OAuth 2.0 Device Authorization Grant (RFC 8628).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\DeviceCodeGrant`.
pub struct DeviceCodeGrant {
    device_codes: Arc<dyn DeviceCodeRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    device_code_ttl: Duration,
    refresh_token_ttl: Duration,
    verification_uri: String,
    retry_interval: u64,
    include_verification_uri_complete: bool,
    interval_visibility: bool,
}

impl DeviceCodeGrant {
    /// Creates a new Device Code grant with bounded `device_code_ttl` and polling `retry_interval` (default 5s).
    pub fn new(
        device_codes: Arc<dyn DeviceCodeRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        device_code_ttl: Duration,
        verification_uri: impl Into<String>,
        retry_interval: u64,
    ) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(
            device_code_ttl,
            bounds.max_device_code_ttl_secs,
            "device_code_ttl",
        )?;
        if retry_interval == 0 || retry_interval > 300 {
            return Err(CryptoError::InvalidLifetime("retry_interval"));
        }
        Ok(Self {
            device_codes,
            refresh_tokens,
            device_code_ttl,
            refresh_token_ttl: Duration::from_secs(DEFAULT_REFRESH_TOKEN_TTL_SECS),
            verification_uri: verification_uri.into(),
            retry_interval,
            include_verification_uri_complete: false,
            interval_visibility: false,
        })
    }

    /// Sets a custom bounded refresh token TTL.
    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(ttl, bounds.max_refresh_token_ttl_secs, "refresh_token_ttl")?;
        self.refresh_token_ttl = ttl;
        Ok(self)
    }

    /// Sets whether `interval` is included in device authorization responses.
    ///
    /// Mirrors PHP `DeviceCodeGrant::setIntervalVisibility(bool)`.
    #[must_use]
    pub const fn with_interval_visibility(mut self, visible: bool) -> Self {
        self.interval_visibility = visible;
        self
    }

    /// Sets whether `verification_uri_complete` is included in device authorization responses.
    ///
    /// Mirrors PHP `DeviceCodeGrant::setIncludeVerificationUriComplete(bool)`.
    #[must_use]
    pub const fn with_include_verification_uri_complete(mut self, include: bool) -> Self {
        self.include_verification_uri_complete = include;
        self
    }

    async fn issue_device_code(
        &self,
        client: &Client,
        scopes: Vec<Scope>,
        ctx: &GrantContext,
    ) -> Result<DeviceCode, OAuthServerError> {
        let now = ctx.clock.now_unix();
        let expires_at = add_ttl(now, self.device_code_ttl)?;

        for attempt in 0..MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
            let id = generate_unique_identifier(40)?;
            let user_code = generate_user_code(DEFAULT_USER_CODE_LENGTH)?;
            let dc = DeviceCode {
                id,
                user_code,
                client: client.clone(),
                user_id: None,
                scopes: scopes.clone(),
                verification_uri: self.verification_uri.clone(),
                interval: self.retry_interval,
                user_approved: false,
                last_polled_at: None,
                expires_at,
            };

            match self.device_codes.persist_device_code(&dc).await {
                Ok(()) => return Ok(dc),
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
}

/// Generates an unbiased random user code from the RFC 8628 20-character consonant alphabet.
pub(crate) fn generate_user_code(length: usize) -> Result<String, OAuthServerError> {
    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 32];
    while out.len() < length {
        getrandom::fill(&mut buf)
            .map_err(|_| OAuthServerError::server_error("Could not generate a random string"))?;
        for &b in &buf {
            // Rejection sampling: 240 is the largest multiple of 20 <= 255.
            if b < 240 {
                out.push(USER_CODE_ALPHABET[(b % 20) as usize] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }
    Ok(out)
}

impl GrantType for DeviceCodeGrant {
    fn identifier(&self) -> &'static str {
        DEVICE_CODE_GRANT_IDENTIFIER
    }

    fn can_respond_to_device_authorization_request(&self, _request: &OAuthRequest) -> bool {
        true
    }

    fn respond_to_device_authorization_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<DeviceCodeResponse, OAuthServerError>> {
        Box::pin(async move {
            let client_id = request
                .body_param("client_id")
                .or_else(|| request.server_param("PHP_AUTH_USER"))
                .ok_or_else(|| OAuthServerError::invalid_request("client_id", None))?;

            let client = get_client_entity_or_fail(client_id, self.identifier(), request, ctx).await?;

            let raw_scope = request.body_param("scope").unwrap_or(&ctx.default_scope);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, None, ctx).await?;

            let device_code = self.issue_device_code(&client, scopes, ctx).await?;

            Ok(DeviceCodeResponse {
                device_code,
                include_verification_uri_complete: self.include_verification_uri_complete,
                include_interval: self.interval_visibility,
            })
        })
    }

    fn complete_device_authorization_request<'a>(
        &'a self,
        device_code: &'a str,
        user_id: &'a str,
        user_approved: bool,
    ) -> RepoFuture<'a, Result<(), OAuthServerError>> {
        Box::pin(async move {
            let mut entity = self
                .device_codes
                .get_device_code_entity(device_code)
                .await
                .map_err(map_repo_err)?
                .ok_or_else(|| {
                    OAuthServerError::invalid_request("device_code", Some("Device code does not exist"))
                })?;

            if user_id.is_empty() {
                return Err(OAuthServerError::invalid_request(
                    "user_id",
                    Some("User ID is required"),
                ));
            }

            entity.user_id = Some(user_id.to_owned());
            entity.user_approved = user_approved;

            self.device_codes
                .persist_device_code(&entity)
                .await
                .map_err(map_repo_err)
        })
    }

    fn respond_to_access_token_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        access_token_ttl: Duration,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<OAuthResponse, OAuthServerError>> {
        Box::pin(async move {
            let client = validate_client(request, self.identifier(), ctx).await?;

            let code_id = request
                .body_param("device_code")
                .ok_or_else(|| OAuthServerError::invalid_request("device_code", None))?;

            let Some(mut entity) = self
                .device_codes
                .get_device_code_entity(code_id)
                .await
                .map_err(map_repo_err)?
            else {
                ctx.emitter.emit(OAuthEvent::UserAuthenticationFailed {
                    request: request.clone(),
                });
                return Err(OAuthServerError::invalid_grant(""));
            };

            let now = ctx.clock.now_unix();
            if now > entity.expires_at {
                return Err(OAuthServerError::expired_token(Some("device_code")));
            }

            if self
                .device_codes
                .is_device_code_revoked(code_id)
                .await
                .map_err(map_repo_err)?
            {
                return Err(OAuthServerError::invalid_request(
                    "device_code",
                    Some("Device code has been revoked"),
                ));
            }

            if entity.client.id != client.id {
                return Err(OAuthServerError::invalid_request(
                    "device_code",
                    Some("Device code was not issued to this client"),
                ));
            }

            if entity.user_id.is_none() {
                let retry_secs = i64::try_from(entity.interval.max(self.retry_interval)).unwrap_or(5);
                let polled_too_soon = entity
                    .last_polled_at
                    .is_some_and(|last| last.saturating_add(retry_secs) > now);

                entity.last_polled_at = Some(now);
                if polled_too_soon {
                    entity.interval = entity
                        .interval
                        .max(self.retry_interval)
                        .saturating_add(5)
                        .min(300);
                }
                self.device_codes
                    .persist_device_code(&entity)
                    .await
                    .map_err(map_repo_err)?;

                if polled_too_soon {
                    return Err(OAuthServerError::slow_down(""));
                }
                return Err(OAuthServerError::authorization_pending(""));
            }

            if !entity.user_approved {
                self.device_codes
                    .revoke_device_code(&entity.id)
                    .await
                    .map_err(map_repo_err)?;
                return Err(OAuthServerError::access_denied(None, None));
            }

            if !self
                .device_codes
                .consume_device_code(&entity.id)
                .await
                .map_err(map_repo_err)?
            {
                return Err(OAuthServerError::invalid_request(
                    "device_code",
                    Some("Device code has been revoked"),
                ));
            }
            let user_id = entity.user_id.as_deref();
            let finalized = ctx
                .scopes
                .finalize_scopes(entity.scopes.clone(), self.identifier(), &client, user_id, None)
                .await
                .map_err(map_repo_err)?;

            let access_token = issue_access_token(access_token_ttl, &client, user_id, finalized, ctx).await?;
            ctx.emitter.emit(OAuthEvent::AccessTokenIssued {
                request: request.clone(),
                access_token: access_token.clone(),
            });

            let refresh_token =
                issue_refresh_token(&access_token, self.refresh_token_ttl, &self.refresh_tokens, ctx).await?;
            if let Some(ref rt) = refresh_token {
                ctx.emitter.emit(OAuthEvent::RefreshTokenIssued {
                    request: request.clone(),
                    refresh_token: rt.clone(),
                });
            }

            render_bearer_response(access_token, refresh_token, ctx)
        })
    }
}
