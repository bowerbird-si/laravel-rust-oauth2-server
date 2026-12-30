//! Authorization Code + PKCE (RFC 7636) grant matching PHP's `Grant\AuthCodeGrant`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::entities::{AuthCode, AuthorizationRequest, Client};
use crate::error::{CryptoError, OAuthServerError, RepositoryError};
use crate::events::OAuthEvent;
use crate::grants::{
    DEFAULT_REFRESH_TOKEN_TTL_SECS, GrantContext, GrantType, LifetimeBounds,
    MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS, add_ttl, generate_unique_identifier, get_client_entity_or_fail,
    issue_access_token, issue_refresh_token, map_repo_err, render_bearer_response, split_scope_string,
    validate_client, validate_redirect_uri, validate_scopes,
};
use crate::http::{OAuthRequest, OAuthResponse, make_redirect_uri};
use crate::json::parse_strict_json;
use crate::repositories::{AuthCodeRepository, RefreshTokenRepository, RepoFuture};
use crate::response::RedirectResponse;
use crate::validators::{CodeChallengeVerifier, PlainVerifier, S256Verifier, is_valid_pkce_token};

/// OAuth 2.0 Authorization Code grant with PKCE (RFC 7636) and replay detection (RFC 6749 §4.1.2).
///
/// Mirrors PHP `League\OAuth2\Server\Grant\AuthCodeGrant`.
///
/// Security defaults:
/// - `require_code_challenge_for_public_clients = true`
/// - `allow_plain_pkce = false` (`S256` enforced unless `allow_plain_pkce(true)` is explicitly enabled)
/// - Single-use atomic auth code consumption with replay detection that revokes issued tokens
pub struct AuthCodeGrant {
    auth_codes: Arc<dyn AuthCodeRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    auth_code_ttl: Duration,
    refresh_token_ttl: Duration,
    require_code_challenge_for_public_clients: bool,
    allow_plain_pkce: bool,
}

impl AuthCodeGrant {
    /// Creates an Authorization Code grant with bounded `auth_code_ttl` (default max 600s).
    pub fn new(
        auth_codes: Arc<dyn AuthCodeRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        auth_code_ttl: Duration,
    ) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(auth_code_ttl, bounds.max_auth_code_ttl_secs, "auth_code_ttl")?;
        Ok(Self {
            auth_codes,
            refresh_tokens,
            auth_code_ttl,
            refresh_token_ttl: Duration::from_secs(DEFAULT_REFRESH_TOKEN_TTL_SECS),
            require_code_challenge_for_public_clients: true,
            allow_plain_pkce: false,
        })
    }

    /// Sets the refresh token TTL (bounded by [`LifetimeBounds::max_refresh_token_ttl_secs`]).
    ///
    /// Mirrors PHP `AbstractGrant::setRefreshTokenTTL`.
    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Result<Self, CryptoError> {
        let bounds = LifetimeBounds::default();
        LifetimeBounds::validate(ttl, bounds.max_refresh_token_ttl_secs, "refresh_token_ttl")?;
        self.refresh_token_ttl = ttl;
        Ok(self)
    }

    /// Disables the PKCE requirement for public clients.
    ///
    /// Mirrors PHP `AuthCodeGrant::disableRequireCodeChallengeForPublicClients()`.
    /// Not recommended for production deployments.
    #[must_use]
    pub const fn disable_require_code_challenge_for_public_clients(mut self) -> Self {
        self.require_code_challenge_for_public_clients = false;
        self
    }

    /// Enables or disables the RFC 7636 `plain` PKCE method (disabled by default; `S256` is always enabled).
    ///
    /// Enable only when migrating legacy clients that depend on PHP's default `PlainVerifier`.
    #[must_use]
    pub const fn allow_plain_pkce(mut self, allow: bool) -> Self {
        self.allow_plain_pkce = allow;
        self
    }

    async fn issue_auth_code(
        &self,
        client: &Client,
        user_id: &str,
        redirect_uri: Option<&str>,
        scopes: Vec<crate::entities::Scope>,
        ctx: &GrantContext,
    ) -> Result<AuthCode, OAuthServerError> {
        let now = ctx.clock.now_unix();
        let expires_at = add_ttl(now, self.auth_code_ttl)?;

        for attempt in 0..MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS {
            let id = generate_unique_identifier(40)?;
            let code = AuthCode {
                id,
                client: client.clone(),
                user_id: user_id.to_owned(),
                redirect_uri: redirect_uri.map(ToOwned::to_owned),
                scopes: scopes.clone(),
                expires_at,
            };

            match self.auth_codes.persist_new_auth_code(&code).await {
                Ok(()) => return Ok(code),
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

    async fn revoke_replayed_code_tokens(
        &self,
        auth_code_id: &str,
        ctx: &GrantContext,
    ) -> Result<(), OAuthServerError> {
        super::close_family(self.refresh_tokens.as_ref(), ctx, &format!("code:{auth_code_id}")).await
    }

    fn verify_pkce(
        &self,
        code_challenge: &str,
        code_challenge_method: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Result<(), OAuthServerError> {
        let verifier =
            code_verifier.ok_or_else(|| OAuthServerError::invalid_request("code_verifier", None))?;

        if !is_valid_pkce_token(verifier) {
            return Err(OAuthServerError::invalid_request(
                "code_verifier",
                Some("Code Verifier must follow the specifications of RFC-7636."),
            ));
        }

        let Some(method) = code_challenge_method else {
            return Err(OAuthServerError::server_error("Missing code challenge method"));
        };

        let verified = match method {
            "S256" => S256Verifier.verify_code_challenge(verifier, code_challenge),
            "plain" if self.allow_plain_pkce => PlainVerifier.verify_code_challenge(verifier, code_challenge),
            "plain" => {
                return Err(OAuthServerError::invalid_request(
                    "code_challenge_method",
                    Some("Code challenge method must be one of `S256`"),
                ));
            }
            other => {
                return Err(OAuthServerError::server_error(&format!(
                    "Unsupported code challenge method `{other}`"
                )));
            }
        };

        if !verified {
            return Err(OAuthServerError::invalid_grant(
                "Failed to verify `code_verifier`.",
            ));
        }

        Ok(())
    }
}

struct DecryptedAuthCode {
    client_id: String,
    redirect_uri: Option<String>,
    auth_code_id: String,
    scopes: Vec<String>,
    user_id: String,
    expire_time: i64,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

fn parse_auth_code_payload(plaintext: &[u8]) -> Result<DecryptedAuthCode, OAuthServerError> {
    let value = parse_strict_json(plaintext)
        .map_err(|_| OAuthServerError::invalid_request("code", Some("Authorization code malformed")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| OAuthServerError::invalid_request("code", Some("Authorization code malformed")))?;

    let auth_code_id = obj
        .get("auth_code_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_request("code", Some("Authorization code malformed")))?
        .to_owned();

    let client_id = obj
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthServerError::invalid_request("code", Some("Authorization code malformed")))?
        .to_owned();

    let user_id = match obj.get("user_id") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => {
            return Err(OAuthServerError::invalid_request(
                "code",
                Some("Authorization code malformed"),
            ));
        }
    };

    let expire_time = obj
        .get("expire_time")
        .and_then(Value::as_i64)
        .ok_or_else(|| OAuthServerError::invalid_request("code", Some("Authorization code malformed")))?;

    let redirect_uri = match obj.get("redirect_uri") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => {
            return Err(OAuthServerError::invalid_request(
                "code",
                Some("Authorization code malformed"),
            ));
        }
    };

    let scopes = match obj.get("scopes") {
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    OAuthServerError::invalid_request("code", Some("Authorization code malformed"))
                })?;
                out.push(s.to_owned());
            }
            out
        }
        None => Vec::new(),
        _ => {
            return Err(OAuthServerError::invalid_request(
                "code",
                Some("Authorization code malformed"),
            ));
        }
    };

    let code_challenge = match obj.get("code_challenge") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => {
            return Err(OAuthServerError::invalid_request(
                "code",
                Some("Authorization code malformed"),
            ));
        }
    };

    let code_challenge_method = match obj.get("code_challenge_method") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => {
            return Err(OAuthServerError::invalid_request(
                "code",
                Some("Authorization code malformed"),
            ));
        }
    };

    Ok(DecryptedAuthCode {
        client_id,
        redirect_uri,
        auth_code_id,
        scopes,
        user_id,
        expire_time,
        code_challenge,
        code_challenge_method,
    })
}

impl GrantType for AuthCodeGrant {
    fn validate_lifetimes(&self, bounds: LifetimeBounds) -> Result<(), CryptoError> {
        LifetimeBounds::validate(self.auth_code_ttl, bounds.max_auth_code_ttl_secs, "auth_code_ttl")?;
        LifetimeBounds::validate(
            self.refresh_token_ttl,
            bounds.max_refresh_token_ttl_secs,
            "refresh_token_ttl",
        )?;
        Ok(())
    }
    fn identifier(&self) -> &'static str {
        "authorization_code"
    }

    fn can_respond_to_authorization_request(&self, request: &OAuthRequest) -> bool {
        request.query_params().get("response_type").map(String::as_str) == Some("code")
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
                Some(st) => make_redirect_uri(&validated_redirect, [("state", st.as_str())], '?'),
                None => make_redirect_uri(&validated_redirect, std::iter::empty(), '?'),
            };

            let raw_scope = request.query_param("scope").unwrap_or(&ctx.default_scope);
            let scope_strs = split_scope_string(raw_scope);
            let scopes = validate_scopes(&scope_strs, Some(error_redirect), ctx).await?;

            let code_challenge = request.query_param("code_challenge").map(ToOwned::to_owned);
            let mut code_challenge_method = None;

            if let Some(ref challenge) = code_challenge {
                let method = request.query_param("code_challenge_method").unwrap_or("plain");

                let allowed = match method {
                    "S256" => true,
                    "plain" => self.allow_plain_pkce,
                    _ => false,
                };

                if !allowed {
                    let hint = if self.allow_plain_pkce {
                        "Code challenge method must be one of `S256`, `plain`"
                    } else {
                        "Code challenge method must be one of `S256`"
                    };
                    return Err(OAuthServerError::invalid_request(
                        "code_challenge_method",
                        Some(hint),
                    ));
                }

                if !is_valid_pkce_token(challenge) {
                    return Err(OAuthServerError::invalid_request(
                        "code_challenge",
                        Some("Code challenge must follow the specifications of RFC-7636."),
                    ));
                }

                code_challenge_method = Some(method.to_owned());
            } else if self.require_code_challenge_for_public_clients && !client.is_confidential {
                return Err(OAuthServerError::invalid_request(
                    "code_challenge",
                    Some("Code challenge must be provided for public clients"),
                ));
            }

            Ok(AuthorizationRequest {
                grant_type_id: self.identifier().to_owned(),
                client,
                user: None,
                redirect_uri,
                state,
                scopes,
                code_challenge,
                code_challenge_method,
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
                let auth_code = self
                    .issue_auth_code(
                        &auth_request.client,
                        &user.id,
                        auth_request.redirect_uri.as_deref(),
                        auth_request.scopes.clone(),
                        ctx,
                    )
                    .await?;

                let mut payload = Map::new();
                payload.insert("client_id".to_owned(), Value::String(auth_code.client.id.clone()));
                payload.insert(
                    "redirect_uri".to_owned(),
                    match &auth_code.redirect_uri {
                        Some(u) => Value::String(u.clone()),
                        None => Value::Null,
                    },
                );
                payload.insert("auth_code_id".to_owned(), Value::String(auth_code.id.clone()));
                payload.insert(
                    "scopes".to_owned(),
                    Value::Array(
                        auth_code
                            .scopes
                            .iter()
                            .map(|s| Value::String(s.id.clone()))
                            .collect(),
                    ),
                );
                payload.insert("user_id".to_owned(), Value::String(auth_code.user_id.clone()));
                payload.insert(
                    "expire_time".to_owned(),
                    Value::Number(auth_code.expires_at.into()),
                );
                payload.insert(
                    "code_challenge".to_owned(),
                    match &auth_request.code_challenge {
                        Some(c) => Value::String(c.clone()),
                        None => Value::Null,
                    },
                );
                payload.insert(
                    "code_challenge_method".to_owned(),
                    match &auth_request.code_challenge_method {
                        Some(m) => Value::String(m.clone()),
                        None => Value::Null,
                    },
                );

                let json_payload = serde_json::to_string(&Value::Object(payload)).map_err(|_| {
                    OAuthServerError::server_error(
                        "An error was encountered when JSON encoding the authorization request response",
                    )
                })?;

                let encrypted = ctx
                    .encryption_key
                    .run(move |k| k.encrypt(json_payload.as_bytes()))
                    .await
                    .map_err(|_| OAuthServerError::server_error("Error encrypting authorization code"))?;

                let mut params: Vec<(&str, &str)> = vec![("code", encrypted.as_str())];
                if let Some(ref st) = auth_request.state {
                    params.push(("state", st.as_str()));
                }

                let location = make_redirect_uri(final_redirect_uri, params, '?');
                return Ok(RedirectResponse::new(location));
            }

            // User denied authorization: redirect back to validated client URI with access_denied.
            let deny_redirect = match &auth_request.state {
                Some(st) => make_redirect_uri(final_redirect_uri, [("state", st.as_str())], '?'),
                None => make_redirect_uri(final_redirect_uri, std::iter::empty(), '?'),
            };
            Err(OAuthServerError::access_denied(
                Some("The user denied the request"),
                Some(deny_redirect),
            ))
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

            let encrypted_code = request
                .body_param("code")
                .ok_or_else(|| OAuthServerError::invalid_request("code", None))?;

            let input = encrypted_code.to_owned();
            let plaintext = ctx
                .encryption_key
                .run(move |k| k.decrypt(&input))
                .await
                .map_err(|_| {
                    OAuthServerError::invalid_grant("Cannot validate the provided authorization code")
                })?;

            let payload = parse_auth_code_payload(&plaintext)?;

            if self
                .auth_codes
                .is_auth_code_revoked(&payload.auth_code_id)
                .await
                .map_err(map_repo_err)?
            {
                // RFC 6749 Section 4.1.2 replay mitigation: revoke tokens issued from this code.
                self.revoke_replayed_code_tokens(&payload.auth_code_id, ctx)
                    .await?;
                return Err(OAuthServerError::invalid_grant(
                    "Authorization code has been revoked",
                ));
            }

            if ctx.clock.now_unix() > payload.expire_time {
                return Err(OAuthServerError::invalid_grant("Authorization code has expired"));
            }

            if payload.client_id != client.id {
                return Err(OAuthServerError::invalid_request(
                    "code",
                    Some("Authorization code was not issued to this client"),
                ));
            }

            let redirect_uri = request.body_param("redirect_uri");
            if payload.redirect_uri.is_some() && redirect_uri.is_none() {
                return Err(OAuthServerError::invalid_request("redirect_uri", None));
            }
            if let Some(provided) = redirect_uri
                && payload.redirect_uri.as_deref() != Some(provided)
            {
                return Err(OAuthServerError::invalid_request(
                    "redirect_uri",
                    Some("Invalid redirect URI"),
                ));
            }

            let scope_refs: Vec<&str> = payload.scopes.iter().map(String::as_str).collect();
            let validated_scopes = validate_scopes(&scope_refs, None, ctx).await?;
            let finalized_scopes = ctx
                .scopes
                .finalize_scopes(
                    validated_scopes,
                    self.identifier(),
                    &client,
                    Some(&payload.user_id),
                    Some(&payload.auth_code_id),
                )
                .await
                .map_err(map_repo_err)?;

            let code_verifier = request.body_param("code_verifier");

            // Block PKCE downgrade when code_verifier is sent without a code_challenge.
            if payload.code_challenge.is_none() && code_verifier.is_some() {
                return Err(OAuthServerError::invalid_request(
                    "code_challenge",
                    Some("code_verifier received when no code_challenge is present"),
                ));
            }

            if let Some(ref challenge) = payload.code_challenge {
                self.verify_pkce(challenge, payload.code_challenge_method.as_deref(), code_verifier)?;
            }

            // Atomically consume the authorization code before issuing tokens to prevent races.
            let consumed = self
                .auth_codes
                .consume_auth_code(&payload.auth_code_id)
                .await
                .map_err(map_repo_err)?;
            if !consumed {
                self.revoke_replayed_code_tokens(&payload.auth_code_id, ctx)
                    .await?;
                return Err(OAuthServerError::invalid_grant(
                    "Authorization code has been revoked",
                ));
            }

            let access_token = issue_access_token(
                access_token_ttl,
                &client,
                Some(&payload.user_id),
                finalized_scopes,
                ctx,
            )
            .await?;
            let refresh_token =
                issue_refresh_token(&access_token, self.refresh_token_ttl, &self.refresh_tokens, ctx).await?;

            super::track_pair(
                self.refresh_tokens.as_ref(),
                ctx,
                &format!("code:{}", payload.auth_code_id),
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
