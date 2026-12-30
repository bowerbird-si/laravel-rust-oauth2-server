//! Conversions between Laravel for Rust HTTP requests/responses and core [`OAuthRequest`]/[`OAuthResponse`].

use laravel::axum::http::{HeaderName, HeaderValue, StatusCode};
use laravel::http::{Request, Response};
use laravel_rust_oauth2_server_core::{
    OAuthRequest, OAuthRequestAttributes, OAuthResponse, OAuthServerError,
};
use serde_json::Value;

/// Request extension attached by [`crate::LaravelResourceServerMiddleware`] after Bearer validation.
///
/// Mirrors PHP PSR-7 request attributes `oauth_access_token_id`, `oauth_client_id`,
/// `oauth_user_id`, and `oauth_scopes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthTokenAttributes(pub OAuthRequestAttributes);

impl OAuthTokenAttributes {
    /// Whether the subject equals the client identifier.
    #[must_use]
    pub fn is_client_token(&self) -> bool {
        self.0.is_client_token()
    }

    /// Returns the verified access token `jti` (`oauth_access_token_id`).
    #[must_use]
    pub fn access_token_id(&self) -> &str {
        &self.0.access_token_id
    }

    /// Returns the verified client identifier (`oauth_client_id`).
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.0.client_id
    }

    /// Returns the verified subject identifier (`oauth_user_id`).
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.0.user_id
    }

    /// Returns the verified scope identifiers (`oauth_scopes`).
    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.0.scopes
    }

    /// Reports whether the token includes the specified `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.0.scopes.iter().any(|s| s == scope)
    }
}

/// Converts a Laravel [`Request`] into a framework-free [`OAuthRequest`].
///
/// Call `request.load_input().await` first when converting POST requests that carry form or JSON
/// bodies so `request.content()` is populated.
pub fn to_oauth_request(request: &Request) -> Result<OAuthRequest, OAuthServerError> {
    convert(request, true)
}
pub(crate) fn convert(request: &Request, include_body: bool) -> Result<OAuthRequest, OAuthServerError> {
    let mut out = OAuthRequest::new(request.method().as_str());

    for (name, value) in request.headers() {
        if let Ok(s) = value.to_str() {
            out = out.with_header(name.as_str(), s);
        }
    }

    if let Some(query) = request.uri().query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            out = out.with_query_param(k.into_owned(), v.into_owned());
        }
    }

    if include_body
        && let Some(bytes) = request.content()
        && !bytes.is_empty()
    {
        let media = request
            .header("content-type")
            .and_then(|ct| ct.split(';').next())
            .map(|m| m.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if media == "application/json" || media.ends_with("+json") {
            {
                let map = serde_json::from_slice::<serde_json::Map<String, Value>>(bytes)
                    .map_err(|_| OAuthServerError::invalid_request("body", None))?;
                for (k, v) in map {
                    match v {
                        Value::String(s) => out = out.with_body_param(k, s),
                        Value::Number(n) => out = out.with_body_param(k, n.to_string()),
                        Value::Bool(b) => out = out.with_body_param(k, b.to_string()),
                        _ => return Err(OAuthServerError::invalid_request("body", None)),
                    }
                }
            }
        } else {
            // Default to application/x-www-form-urlencoded per RFC 6749 token endpoint rules.
            for (k, v) in url::form_urlencoded::parse(bytes) {
                out = out.with_body_param(k.into_owned(), v.into_owned());
            }
        }
    }

    Ok(out)
}

/// Converts a framework-free [`OAuthResponse`] into a Laravel [`Response`].
pub fn from_oauth_response(resp: OAuthResponse) -> Response {
    let status = StatusCode::from_u16(resp.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut out = Response::new(resp.body().to_owned()).with_status(status);
    for (k, v) in resp.headers() {
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            out.headers_mut().insert(name, value);
        }
    }
    out
}

/// Renders an [`OAuthServerError`] directly into a Laravel [`Response`].
pub fn error_to_response(err: &OAuthServerError, use_fragment: bool) -> Response {
    from_oauth_response(err.to_http_response(use_fragment))
}
