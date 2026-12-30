//! OAuth 2.0 response types matching PHP's `ResponseTypes\*`.

use serde_json::{Map, Value};

use crate::defuse::EncryptionKey;
use crate::entities::{AccessToken, DeviceCode, RefreshToken};
use crate::error::OAuthServerError;
use crate::http::OAuthResponse;

/// Hook for adding custom fields to a [`BearerTokenResponse`].
///
/// Mirrors PHP `BearerTokenResponse::getExtraParams(AccessTokenEntityInterface)`.
/// Standard OAuth 2.0 fields (`token_type`, `expires_in`, `access_token`, `refresh_token`)
/// always overwrite colliding keys from `extra_params`, matching PHP `array_merge`.
pub trait ExtraParamsProvider: Send + Sync {
    /// Returns extra JSON fields to merge into the token response.
    fn extra_params(&self, access_token: &AccessToken) -> Map<String, Value>;
}

impl<F> ExtraParamsProvider for F
where
    F: Fn(&AccessToken) -> Map<String, Value> + Send + Sync,
{
    fn extra_params(&self, access_token: &AccessToken) -> Map<String, Value> {
        (self)(access_token)
    }
}

/// Bearer token JSON HTTP response matching PHP's `ResponseTypes\BearerTokenResponse`.
#[derive(Clone)]
pub struct BearerTokenResponse {
    /// Issued access token entity.
    pub access_token: AccessToken,
    /// Optional issued refresh token entity (encrypted with Defuse v2 when rendered).
    pub refresh_token: Option<RefreshToken>,
    /// Optional extra JSON response fields (standard fields take precedence).
    pub extra_params: Map<String, Value>,
}

impl BearerTokenResponse {
    /// Renders the HTTP 200 JSON response with `Cache-Control: no-store` and `Pragma: no-cache`.
    pub fn to_http_response(
        &self,
        encryption_key: &EncryptionKey,
        now_unix: i64,
    ) -> Result<OAuthResponse, OAuthServerError> {
        let expires_in = self.access_token.expires_at.saturating_sub(now_unix).max(0);

        let mut params = self.extra_params.clone();
        params.insert("token_type".to_owned(), Value::String("Bearer".to_owned()));
        params.insert("expires_in".to_owned(), Value::Number(expires_in.into()));
        params.insert(
            "access_token".to_owned(),
            Value::String(self.access_token.jwt.clone()),
        );

        if let Some(rt) = &self.refresh_token {
            let mut rt_payload = Map::new();
            rt_payload.insert("client_id".to_owned(), Value::String(rt.client_id.clone()));
            rt_payload.insert("refresh_token_id".to_owned(), Value::String(rt.id.clone()));
            rt_payload.insert(
                "access_token_id".to_owned(),
                Value::String(rt.access_token_id.clone()),
            );
            rt_payload.insert(
                "scopes".to_owned(),
                Value::Array(rt.scopes.iter().map(|s| Value::String(s.clone())).collect()),
            );
            rt_payload.insert(
                "user_id".to_owned(),
                match &rt.user_id {
                    Some(uid) => Value::String(uid.clone()),
                    None => Value::Null,
                },
            );
            rt_payload.insert("expire_time".to_owned(), Value::Number(rt.expires_at.into()));

            let rt_json = serde_json::to_string(&Value::Object(rt_payload)).map_err(|_| {
                OAuthServerError::server_error("Error encountered JSON encoding the refresh token payload")
            })?;
            let encrypted = encryption_key
                .encrypt(rt_json.as_bytes())
                .map_err(|_| OAuthServerError::server_error("Error encrypting refresh token"))?;
            params.insert("refresh_token".to_owned(), Value::String(encrypted));
        }

        let body = serde_json::to_string(&Value::Object(params)).map_err(|_| {
            OAuthServerError::server_error("Error encountered JSON encoding response parameters")
        })?;

        Ok(OAuthResponse::new(200)
            .with_header("pragma", "no-cache")
            .with_header("cache-control", "no-store")
            .with_header("content-type", "application/json; charset=UTF-8")
            .with_body(body))
    }
}

/// HTTP 302 redirect response matching PHP's `ResponseTypes\RedirectResponse`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectResponse {
    /// Target `Location` URI.
    pub redirect_uri: String,
}

impl RedirectResponse {
    /// Creates a redirect response pointing to `redirect_uri`.
    #[must_use]
    pub fn new(redirect_uri: impl Into<String>) -> Self {
        Self {
            redirect_uri: redirect_uri.into(),
        }
    }

    /// Renders the HTTP 302 `Location` response.
    #[must_use]
    pub fn to_http_response(&self) -> OAuthResponse {
        OAuthResponse::new(302).with_header("location", &self.redirect_uri)
    }
}

/// RFC 8628 device authorization response matching PHP's `ResponseTypes\DeviceCodeResponse`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCodeResponse {
    /// Issued device code entity.
    pub device_code: DeviceCode,
    /// Whether to include `verification_uri_complete` in the JSON payload.
    pub include_verification_uri_complete: bool,
    /// Whether to include `interval` in the JSON payload.
    pub include_interval: bool,
}

impl DeviceCodeResponse {
    /// Renders the HTTP 200 RFC 8628 JSON response.
    pub fn to_http_response(&self, now_unix: i64) -> Result<OAuthResponse, OAuthServerError> {
        let expires_in = self.device_code.expires_at.saturating_sub(now_unix).max(0);

        let mut params = Map::new();
        params.insert(
            "device_code".to_owned(),
            Value::String(self.device_code.id.clone()),
        );
        params.insert(
            "user_code".to_owned(),
            Value::String(self.device_code.user_code.clone()),
        );
        params.insert(
            "verification_uri".to_owned(),
            Value::String(self.device_code.verification_uri.clone()),
        );
        params.insert("expires_in".to_owned(), Value::Number(expires_in.into()));

        if self.include_verification_uri_complete {
            params.insert(
                "verification_uri_complete".to_owned(),
                Value::String(self.device_code.verification_uri_complete()),
            );
        }
        if self.include_interval {
            params.insert(
                "interval".to_owned(),
                Value::Number(self.device_code.interval.into()),
            );
        }

        let body = serde_json::to_string(&Value::Object(params)).map_err(|_| {
            OAuthServerError::server_error("Error encountered JSON encoding response parameters")
        })?;

        Ok(OAuthResponse::new(200)
            .with_header("pragma", "no-cache")
            .with_header("cache-control", "no-store")
            .with_header("content-type", "application/json; charset=UTF-8")
            .with_body(body))
    }
}

impl std::fmt::Debug for RedirectResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedirectResponse([REDACTED])")
    }
}

impl std::fmt::Debug for DeviceCodeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceCodeResponse([REDACTED])")
    }
}

impl std::fmt::Debug for BearerTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerTokenResponse([REDACTED])")
    }
}
