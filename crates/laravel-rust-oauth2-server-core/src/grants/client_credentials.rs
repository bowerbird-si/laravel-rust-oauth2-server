//! Client Credentials grant matching PHP's `Grant\ClientCredentialsGrant`.

use std::time::Duration;

use crate::error::OAuthServerError;
use crate::events::OAuthEvent;
use crate::grants::{
    GrantContext, GrantType, issue_access_token, map_repo_err, render_bearer_response, split_scope_string,
    validate_client, validate_scopes,
};
use crate::http::{OAuthRequest, OAuthResponse};
use crate::repositories::RepoFuture;

/// OAuth 2.0 Client Credentials grant (RFC 6749 Section 4.4).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\ClientCredentialsGrant`.
/// Requires a confidential client and issues an access token without a refresh token.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClientCredentialsGrant;

impl ClientCredentialsGrant {
    /// Creates a new Client Credentials grant instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl GrantType for ClientCredentialsGrant {
    fn identifier(&self) -> &'static str {
        "client_credentials"
    }

    fn respond_to_access_token_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        access_token_ttl: Duration,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<OAuthResponse, OAuthServerError>> {
        Box::pin(async move {
            let client = validate_client(request, self.identifier(), ctx).await?;

            if !client.is_confidential {
                ctx.emitter.emit(OAuthEvent::ClientAuthenticationFailed {
                    request: request.clone(),
                });
                return Err(OAuthServerError::invalid_client(request));
            }

            let raw_scope = request.body_param("scope").unwrap_or(&ctx.default_scope);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, None, ctx).await?;

            let finalized = ctx
                .scopes
                .finalize_scopes(scopes, self.identifier(), &client, None, None)
                .await
                .map_err(map_repo_err)?;

            let access_token = issue_access_token(access_token_ttl, &client, None, finalized, ctx).await?;

            ctx.emitter.emit(OAuthEvent::AccessTokenIssued {
                request: request.clone(),
                access_token: access_token.clone(),
            });

            render_bearer_response(access_token, None, ctx).await
        })
    }
}
