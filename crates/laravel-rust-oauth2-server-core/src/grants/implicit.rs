//! Legacy Implicit grant matching PHP's `Grant\ImplicitGrant`.
//!
//! **Discouraged:** The OAuth 2.0 Implicit grant is omitted from OAuth 2.1 because access tokens
//! returned in redirect URIs leak through browser history and referrer headers. Prefer
//! [`crate::grants::AuthCodeGrant`] with PKCE (`S256`) for all new applications.

use std::time::Duration;

use crate::entities::AuthorizationRequest;
use crate::error::{CryptoError, OAuthServerError};
use crate::events::OAuthEvent;
use crate::grants::{
    GrantContext, GrantType, LifetimeBounds, get_client_entity_or_fail, issue_access_token, map_repo_err,
    split_scope_string, validate_redirect_uri, validate_scopes,
};
use crate::http::{OAuthRequest, make_redirect_uri};
use crate::repositories::RepoFuture;
use crate::response::RedirectResponse;

/// Legacy OAuth 2.0 Implicit grant (RFC 6749 Section 4.2).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\ImplicitGrant`.
///
/// **Security note:** This grant is legacy and discouraged by OAuth 2.1. It is never enabled by
/// default; prefer Authorization Code + PKCE (`S256`).
#[derive(Clone, Debug)]
pub struct ImplicitGrant {
    access_token_ttl: Duration,
    query_delimiter: char,
}

impl ImplicitGrant {
    /// Creates a legacy Implicit grant with bounded `access_token_ttl` and `#` fragment delimiter.
    pub fn new(access_token_ttl: Duration) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(
            access_token_ttl,
            bounds.max_access_token_ttl_secs,
            "access_token_ttl",
        )?;
        Ok(Self {
            access_token_ttl,
            query_delimiter: '#',
        })
    }

    /// Configures the redirect parameter delimiter (default `'#'`; PHP supports `'#'` or `'?'`).
    #[must_use]
    pub const fn with_query_delimiter(mut self, delimiter: char) -> Self {
        self.query_delimiter = delimiter;
        self
    }

    /// Returns the configured redirect delimiter.
    #[must_use]
    pub const fn query_delimiter(&self) -> char {
        self.query_delimiter
    }
}

impl GrantType for ImplicitGrant {
    fn validate_lifetimes(&self, bounds: LifetimeBounds) -> Result<(), CryptoError> {
        LifetimeBounds::validate(
            self.access_token_ttl,
            bounds.max_access_token_ttl_secs,
            "access_token_ttl",
        )?;
        Ok(())
    }
    fn identifier(&self) -> &'static str {
        "implicit"
    }

    fn can_respond_to_access_token_request(&self, _request: &OAuthRequest) -> bool {
        false
    }

    fn can_respond_to_authorization_request(&self, request: &OAuthRequest) -> bool {
        request.query_params().get("response_type").map(String::as_str) == Some("token")
            && request.has_query_param("client_id")
    }

    fn validate_authorization_request<'a>(
        &'a self,
        request: &'a OAuthRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<AuthorizationRequest, OAuthServerError>> {
        Box::pin(async move {
            let client_id = request
                .query_param("client_id")
                .or_else(|| request.server_param("PHP_AUTH_USER"))
                .ok_or_else(|| OAuthServerError::invalid_request("client_id", None))?;

            let client = get_client_entity_or_fail(client_id, self.identifier(), request, ctx).await?;

            let redirect_uri = request.query_param("redirect_uri").map(ToOwned::to_owned);
            let validated_redirect = if let Some(ref uri) = redirect_uri {
                validate_redirect_uri(uri, &client, request, ctx)?;
                uri.clone()
            } else if let Some(single) = client.single_redirect_uri() {
                validate_redirect_uri(single, &client, request, ctx)?;
                single.to_owned()
            } else {
                ctx.emitter.emit(OAuthEvent::ClientAuthenticationFailed {
                    request: request.clone(),
                });
                return Err(OAuthServerError::invalid_client(request));
            };

            let state = request.query_param("state").map(ToOwned::to_owned);
            let error_redirect = match &state {
                Some(st) => make_redirect_uri(
                    &validated_redirect,
                    [("state", st.as_str())],
                    self.query_delimiter,
                ),
                None => make_redirect_uri(&validated_redirect, std::iter::empty(), self.query_delimiter),
            };

            let raw_scope = request.query_param("scope").unwrap_or(&ctx.default_scope);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, Some(error_redirect), ctx).await?;

            Ok(AuthorizationRequest {
                grant_type_id: self.identifier().to_owned(),
                client,
                user: None,
                redirect_uri,
                state,
                scopes,
                code_challenge: None,
                code_challenge_method: None,
                authorization_approved: false,
            })
        })
    }

    fn complete_authorization_request<'a>(
        &'a self,
        auth_request: &'a AuthorizationRequest,
        ctx: &'a GrantContext,
    ) -> RepoFuture<'a, Result<RedirectResponse, OAuthServerError>> {
        Box::pin(async move {
            let user = auth_request.user.as_ref().ok_or_else(|| {
                OAuthServerError::server_error(
                    "A User should be set on the AuthorizationRequest before completion",
                )
            })?;

            let final_redirect_uri = auth_request
                .redirect_uri
                .as_deref()
                .or_else(|| auth_request.client.single_redirect_uri())
                .ok_or_else(|| OAuthServerError::server_error("Client has no validated redirect URI"))?;

            if auth_request.authorization_approved {
                let finalized = ctx
                    .scopes
                    .finalize_scopes(
                        auth_request.scopes.clone(),
                        self.identifier(),
                        &auth_request.client,
                        Some(&user.id),
                        None,
                    )
                    .await
                    .map_err(map_repo_err)?;

                let access_token = issue_access_token(
                    self.access_token_ttl,
                    &auth_request.client,
                    Some(&user.id),
                    finalized,
                    ctx,
                )
                .await?;

                let expires_in = access_token
                    .expires_at
                    .saturating_sub(ctx.clock.now_unix())
                    .max(0)
                    .to_string();

                let mut params: Vec<(&str, &str)> = vec![
                    ("access_token", access_token.jwt.as_str()),
                    ("token_type", "Bearer"),
                    ("expires_in", expires_in.as_str()),
                ];
                if let Some(ref st) = auth_request.state {
                    params.push(("state", st.as_str()));
                }

                let location = make_redirect_uri(final_redirect_uri, params, self.query_delimiter);
                return Ok(RedirectResponse::new(location));
            }

            let deny_redirect = match &auth_request.state {
                Some(st) => {
                    make_redirect_uri(final_redirect_uri, [("state", st.as_str())], self.query_delimiter)
                }
                None => make_redirect_uri(final_redirect_uri, std::iter::empty(), self.query_delimiter),
            };
            Err(OAuthServerError::access_denied(
                Some("The user denied the request"),
                Some(deny_redirect),
            ))
        })
    }
}
