//! Refresh Token grant (with rotation) matching PHP's `Grant\RefreshTokenGrant`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::error::{CryptoError, OAuthServerError};
use crate::events::OAuthEvent;
use crate::grants::{
    DEFAULT_REFRESH_TOKEN_TTL_SECS, GrantContext, GrantType, LifetimeBounds, issue_access_token,
    issue_refresh_token, map_repo_err, render_bearer_response, split_scope_string, validate_client,
    validate_scopes,
};
use crate::http::{OAuthRequest, OAuthResponse};
use crate::json::parse_strict_json;
use crate::repositories::{RefreshTokenRepository, RepoFuture};

/// OAuth 2.0 Refresh Token grant with rotation and scope narrowing (RFC 6749 Section 6).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\RefreshTokenGrant`.
pub struct RefreshTokenGrant {
    revoke_family: bool,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    refresh_token_ttl: Duration,
}

impl RefreshTokenGrant {
    /// Close the entire token family when a rotated token is presented again.
    #[must_use]
    pub const fn revoke_family_on_reuse(mut self, enabled: bool) -> Self {
        self.revoke_family = enabled;
        self
    }

    /// Creates a new Refresh Token grant with default 30-day (`P1M`) refresh token TTL.
    #[must_use]
    pub fn new(refresh_tokens: Arc<dyn RefreshTokenRepository>) -> Self {
        Self {
            revoke_family: false,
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

struct DecryptedRefreshToken {
    client_id: String,
    refresh_token_id: String,
    access_token_id: String,
    scopes: Vec<String>,
    user_id: Option<String>,
    expire_time: i64,
}

fn parse_refresh_token_payload(plaintext: &[u8]) -> Result<DecryptedRefreshToken, OAuthServerError> {
    let val = parse_strict_json(plaintext)
        .map_err(|_| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?;

    let client_id = obj
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?
        .to_owned();

    let refresh_token_id = obj
        .get("refresh_token_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?
        .to_owned();

    let access_token_id = obj
        .get("access_token_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?
        .to_owned();

    let expire_time = obj
        .get("expire_time")
        .and_then(Value::as_i64)
        .ok_or_else(|| OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token")))?;

    let scopes = match obj.get("scopes") {
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token"))
                })?;
                out.push(s.to_owned());
            }
            out
        }
        None => Vec::new(),
        _ => {
            return Err(OAuthServerError::invalid_refresh_token(Some(
                "Cannot decrypt the refresh token",
            )));
        }
    };

    let user_id = match obj.get("user_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => {
            return Err(OAuthServerError::invalid_refresh_token(Some(
                "Cannot decrypt the refresh token",
            )));
        }
    };

    Ok(DecryptedRefreshToken {
        client_id,
        refresh_token_id,
        access_token_id,
        scopes,
        user_id,
        expire_time,
    })
}

impl GrantType for RefreshTokenGrant {
    fn validate_lifetimes(&self, bounds: LifetimeBounds) -> Result<(), CryptoError> {
        LifetimeBounds::validate(
            self.refresh_token_ttl,
            bounds.max_refresh_token_ttl_secs,
            "refresh_token_ttl",
        )?;
        Ok(())
    }
    fn identifier(&self) -> &'static str {
        "refresh_token"
    }

    fn respond_to_access_token_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        access_token_ttl: Duration,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<OAuthResponse, OAuthServerError>> {
        Box::pin(async move {
            let client = validate_client(request, self.identifier(), ctx).await?;

            let encrypted = request
                .body_param("refresh_token")
                .ok_or_else(|| OAuthServerError::invalid_request("refresh_token", None))?;

            let input = encrypted.to_owned();
            let plaintext = ctx
                .encryption_key
                .run(move |k| k.decrypt(&input))
                .await
                .map_err(|_| {
                    OAuthServerError::invalid_refresh_token(Some("Cannot decrypt the refresh token"))
                })?;
            let old = parse_refresh_token_payload(&plaintext)?;

            if old.client_id != client.id {
                ctx.emitter.emit(OAuthEvent::RefreshTokenClientFailed {
                    request: request.clone(),
                });
                return Err(OAuthServerError::invalid_refresh_token(Some(
                    "Token is not linked to client",
                )));
            }

            if old.expire_time < ctx.clock.now_unix() {
                return Err(OAuthServerError::invalid_refresh_token(Some("Token has expired")));
            }

            let family = self
                .refresh_tokens
                .token_family(&old.refresh_token_id)
                .await
                .map_err(map_repo_err)?;
            let reused = || async {
                ctx.emitter.emit(OAuthEvent::RefreshTokenReused {
                    token_id: old.refresh_token_id.clone(),
                    user_id: old.user_id.clone(),
                    client_id: old.client_id.clone(),
                });
                if self.revoke_family {
                    super::close_family(self.refresh_tokens.as_ref(), ctx, &family).await?;
                }
                Err(OAuthServerError::invalid_refresh_token(Some(
                    "Token has been revoked",
                )))
            };
            if self
                .refresh_tokens
                .is_refresh_token_revoked(&old.refresh_token_id)
                .await
                .map_err(map_repo_err)?
            {
                return reused().await;
            }

            let default_scopes = old.scopes.join(" ");
            let raw_scope = request.body_param("scope").unwrap_or(&default_scopes);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, None, ctx).await?;

            // Scope narrowing check: refreshed tokens may only request original scopes or a subset.
            let original: std::collections::HashSet<_> = old.scopes.iter().collect();
            for scope in &scopes {
                if !original.contains(&scope.id) {
                    return Err(OAuthServerError::invalid_scope(&scope.id, None));
                }
            }

            let finalized = ctx
                .scopes
                .finalize_scopes(scopes, self.identifier(), &client, old.user_id.as_deref(), None)
                .await
                .map_err(map_repo_err)?;

            // Revoke old tokens (atomically consume refresh token when rotation is enabled).
            if ctx.revoke_refresh_tokens {
                let consumed = self
                    .refresh_tokens
                    .consume_refresh_token(&old.refresh_token_id)
                    .await
                    .map_err(map_repo_err)?;
                if !consumed {
                    return reused().await;
                }
            }
            ctx.access_tokens
                .revoke_access_token(&old.access_token_id)
                .await
                .map_err(map_repo_err)?;

            let access_token =
                issue_access_token(access_token_ttl, &client, old.user_id.as_deref(), finalized, ctx).await?;
            let refresh_token =
                issue_refresh_token(&access_token, self.refresh_token_ttl, &self.refresh_tokens, ctx).await?;
            super::track_pair(
                self.refresh_tokens.as_ref(),
                ctx,
                &family,
                &access_token,
                refresh_token.as_ref(),
            )
            .await?;
            ctx.emitter.emit(OAuthEvent::AccessTokenIssued {
                request: request.clone(),
                access_token: access_token.clone(),
            });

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
