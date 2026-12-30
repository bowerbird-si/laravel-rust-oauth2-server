//! Laravel HTTP middleware matching PHP's `ResourceServerMiddleware` and `AuthorizationServerMiddleware`.

use laravel::http::{Middleware, Next, Request, Response};
use laravel_rust_oauth2_server_core::{AuthorizationServer, OAuthServerError, ResourceServer};

use crate::http::{OAuthTokenAttributes, error_to_response, from_oauth_response, to_oauth_request};

/// Laravel middleware validating OAuth 2.0 Bearer access tokens on protected routes.
///
/// Mirrors PHP `League\OAuth2\Server\Middleware\ResourceServerMiddleware`.
/// Removes any stale [`OAuthTokenAttributes`] before validation, attaches freshly verified
/// attributes on success, and returns a 401 JSON OAuth error response on failure.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct LaravelResourceServerMiddleware;

impl LaravelResourceServerMiddleware {
    /// Creates a new resource server middleware instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Middleware for LaravelResourceServerMiddleware {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        request.extensions_mut().remove::<OAuthTokenAttributes>();
        let server = laravel::container::resolve::<ResourceServer>().await?;
        let oauth_req = match crate::http::convert(&request, false) {
            Ok(req) => req,
            Err(e) => return Ok(error_to_response(&e, false)),
        };
        match server.validate_authenticated_request(&oauth_req).await {
            Ok(validated) => {
                if let Some(attrs) = validated.oauth_attributes().cloned() {
                    request.extensions_mut().insert(OAuthTokenAttributes(attrs));
                }
                Ok(next.run(request).await)
            }
            Err(err) => Ok(error_to_response(&err, false)),
        }
    }
}

/// Laravel middleware handling OAuth 2.0 token endpoint requests (`POST /oauth/token`).
///
/// Mirrors PHP `League\OAuth2\Server\Middleware\AuthorizationServerMiddleware`.
/// Loads the request body, executes [`AuthorizationServer::respond_to_access_token_request`],
/// and returns either the HTTP 200 JSON token response or the rendered [`OAuthServerError`] response.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct LaravelAuthorizationServerMiddleware;

impl LaravelAuthorizationServerMiddleware {
    /// Creates a new authorization server token endpoint middleware instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Middleware for LaravelAuthorizationServerMiddleware {
    async fn handle(&self, mut request: Request, _next: Next) -> laravel::Result<Response> {
        if request.load_input().await.is_err() {
            return Ok(error_to_response(
                &OAuthServerError::invalid_request("body", None),
                false,
            ));
        }
        let server = laravel::container::resolve::<AuthorizationServer>().await?;
        let oauth_req = match to_oauth_request(&request) {
            Ok(req) => req,
            Err(e) => return Ok(error_to_response(&e, false)),
        };
        match server.respond_to_access_token_request(&oauth_req).await {
            Ok(resp) => Ok(from_oauth_response(resp)),
            Err(err) => Ok(error_to_response(&err, false)),
        }
    }
}

/// Laravel middleware enforcing that the authenticated OAuth 2.0 access token includes all required scopes.
///
/// Must run after [`LaravelResourceServerMiddleware`]. Returns HTTP 403 `access_denied` if any
/// required scope is absent.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RequireScopes {
    scopes: Vec<String>,
}

impl RequireScopes {
    /// Creates middleware requiring every scope in `scopes`.
    #[must_use]
    pub fn all<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for RequireScopes {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(attrs) = request.extension::<OAuthTokenAttributes>() else {
            let err = OAuthServerError::access_denied(Some("Missing OAuth token attributes"), None);
            return Ok(error_to_response(&err, false));
        };

        for required in &self.scopes {
            if !attrs.has_scope(required) {
                let err = OAuthServerError::new(
                    "The resource owner or authorization server denied the request.",
                    9,
                    "access_denied",
                    403,
                    Some(format!("Missing required scope `{required}`")),
                    None,
                );
                return Ok(error_to_response(&err, false));
            }
        }

        Ok(next.run(request).await)
    }
}
