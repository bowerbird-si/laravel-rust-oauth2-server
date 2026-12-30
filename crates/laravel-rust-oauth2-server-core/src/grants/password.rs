//! Legacy Resource Owner Password Credentials grant matching PHP's `Grant\PasswordGrant`.
//!
//! **Discouraged:** The OAuth 2.0 Password grant is omitted from OAuth 2.1 because it exposes
//! end-user credentials directly to the client. Prefer [`crate::grants::AuthCodeGrant`] with
//! PKCE (`S256`) for all new applications.

use std::sync::Arc;
use std::time::Duration;

use crate::error::{CryptoError, OAuthServerError};
use crate::events::OAuthEvent;
use crate::grants::{
    DEFAULT_REFRESH_TOKEN_TTL_SECS, GrantContext, GrantType, LifetimeBounds, issue_access_token,
    issue_refresh_token, map_repo_err, render_bearer_response, split_scope_string, validate_client,
    validate_scopes,
};
use crate::http::{OAuthRequest, OAuthResponse};
use crate::repositories::{RefreshTokenRepository, RepoFuture, UserRepository};

/// Legacy OAuth 2.0 Resource Owner Password Credentials grant (RFC 6749 Section 4.3).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\PasswordGrant`.
///
/// **Security note:** This grant is legacy and discouraged by OAuth 2.1. It is never enabled by
/// default; prefer Authorization Code + PKCE (`S256`).
pub struct PasswordGrant {
    users: Arc<dyn UserRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    refresh_token_ttl: Duration,
}

impl PasswordGrant {
    /// Creates a legacy Password grant with default 30-day (`P1M`) refresh token TTL.
    #[must_use]
    pub fn new(users: Arc<dyn UserRepository>, refresh_tokens: Arc<dyn RefreshTokenRepository>) -> Self {
        Self {
            users,
            refresh_tokens,
            refresh_token_ttl: Duration::from_secs(DEFAULT_REFRESH_TOKEN_TTL_SECS),
        }
    }

    /// Sets a custom bounded refresh token TTL.
    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(ttl, bounds.max_refresh_token_ttl_secs, "refresh_token_ttl")?;
        self.refresh_token_ttl = ttl;
        Ok(self)
    }
}

impl GrantType for PasswordGrant {
    fn validate_lifetimes(&self, bounds: LifetimeBounds) -> Result<(), CryptoError> {
        LifetimeBounds::validate(
            self.refresh_token_ttl,
            bounds.max_refresh_token_ttl_secs,
            "refresh_token_ttl",
        )?;
        Ok(())
    }
    fn identifier(&self) -> &'static str {
        "password"
    }

    fn respond_to_access_token_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        access_token_ttl: Duration,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<OAuthResponse, OAuthServerError>> {
        Box::pin(async move {
            let client = validate_client(request, self.identifier(), ctx).await?;

            let raw_scope = request.body_param("scope").unwrap_or(&ctx.default_scope);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, None, ctx).await?;

            let username = request
                .body_param("username")
                .ok_or_else(|| OAuthServerError::invalid_request("username", None))?;
            let password = request
                .body_param("password")
                .ok_or_else(|| OAuthServerError::invalid_request("password", None))?;

            let user = self
                .users
                .get_user_entity_by_credentials(username, password, self.identifier(), &client)
                .await
                .map_err(map_repo_err)?;

            let Some(user) = user else {
                ctx.emitter.emit(OAuthEvent::UserAuthenticationFailed {
                    request: request.clone(),
                });
                return Err(OAuthServerError::invalid_credentials());
            };

            let finalized = ctx
                .scopes
                .finalize_scopes(scopes, self.identifier(), &client, Some(&user.id), None)
                .await
                .map_err(map_repo_err)?;

            let access_token =
                issue_access_token(access_token_ttl, &client, Some(&user.id), finalized, ctx).await?;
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

            render_bearer_response(access_token, refresh_token, ctx).await
        })
    }
}
