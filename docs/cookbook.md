# Cookbook

## Run the Laravel 0.7 example

The [complete application test](../crates/laravel-rust-oauth2-server/tests/adapter.rs) registers the provider, issues a token and calls a protected route in memory. It uses synthetic clients and test keys. Run it from the repository root.

```sh
cargo test -p laravel-rust-oauth2-server --test adapter service_provider_and_laravel_middleware_end_to_end
```

Use a shared store across workers. Claim the code or rotating refresh token in a single conditional write before issuing tokens. For example, update a row only where its identifier matches and its consumption timestamp is null. Check the affected row count. Return `true` for exactly one updated row from `consume_auth_code`, `consume_device_code` and `consume_refresh_token`. Propagate storage errors. Revoking the old access token is a separate operation.


Task-oriented recipes covering Authorization Code with PKCE, Client Credentials API protection, Device Authorization polling, custom persistence, and PHP Defuse token migration.

## Recipe 1: SPA Authorization Code + PKCE (`S256`) with refresh rotation

**Goal:** Issue an authorization code to a public client using PKCE `S256`, exchange it for a Bearer JWT and encrypted refresh token, and rotate the refresh token.

**Setup:** Enable `AuthCodeGrant` and `RefreshTokenGrant` on `AuthorizationServer`.

```rust
use std::sync::Arc;
use std::time::Duration;

use laravel_rust_oauth2_server::{
    AuthCodeGrant, AuthorizationServer, Client, EncryptionKey, InMemoryAccessTokenRepository,
    InMemoryAuthCodeRepository, InMemoryClientRepository, InMemoryRefreshTokenRepository,
    InMemoryScopeRepository, OAuthRequest, PrivateKey, RefreshTokenGrant, S256Verifier, User,
};
use serde_json::Value;

pub async fn spa_flow(private_key: PrivateKey) -> Result<(), Box<dyn std::error::Error>> {
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new("spa-client", "SPA", "https://app.example.test/callback", false),
        None,
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read", "write"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let mut server = AuthorizationServer::new(
        clients,
        access_tokens,
        scopes,
        private_key,
        EncryptionKey::generate()?,
    );
    server.enable_grant_type(
        AuthCodeGrant::new(auth_codes, refresh_tokens.clone(), Duration::from_secs(300))?,
        Some(Duration::from_secs(3600)),
    )?;
    server.enable_grant_type(
        RefreshTokenGrant::new(refresh_tokens),
        Some(Duration::from_secs(3600)),
    )?;

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = S256Verifier::compute_challenge(verifier);

    let mut auth_req = server
        .validate_authorization_request(
            &OAuthRequest::new("GET")
                .with_query_param("response_type", "code")
                .with_query_param("client_id", "spa-client")
                .with_query_param("redirect_uri", "https://app.example.test/callback")
                .with_query_param("scope", "read write")
                .with_query_param("code_challenge", &challenge)
                .with_query_param("code_challenge_method", "S256"),
        )
        .await?;
    auth_req.set_user(User::new("user-42"));
    auth_req.set_authorization_approved(true);

    let redirect = server.complete_authorization_request(&auth_req).await?;
    let location = redirect.header("location").ok_or("missing location")?;
    let code = url::Url::parse(location)?
        .query_pairs()
        .find(|(k, _)| k == "code")
        .ok_or("missing code")?
        .1
        .into_owned();

    let token_resp = server
        .respond_to_access_token_request(
            &OAuthRequest::new("POST")
                .with_body_param("grant_type", "authorization_code")
                .with_body_param("client_id", "spa-client")
                .with_body_param("redirect_uri", "https://app.example.test/callback")
                .with_body_param("code", &code)
                .with_body_param("code_verifier", verifier),
        )
        .await?;
    let tokens: Value = serde_json::from_str(token_resp.body())?;
    let refresh_token = tokens["refresh_token"].as_str().ok_or("missing refresh_token")?;

    // Rotate with a narrower scope subset ("read" only).
    let rotated = server
        .respond_to_access_token_request(
            &OAuthRequest::new("POST")
                .with_body_param("grant_type", "refresh_token")
                .with_body_param("client_id", "spa-client")
                .with_body_param("refresh_token", refresh_token)
                .with_body_param("scope", "read"),
        )
        .await?;
    assert_eq!(rotated.status(), 200);
    Ok(())
}
```

**How it works and pitfalls:** `AuthCodeGrant` rejects public clients without PKCE `S256` by default. If the original `code` is submitted a second time, `AuthCodeGrant` returns `invalid_grant` and revokes previously issued tokens.

## Recipe 2: Machine-to-machine API route with Client Credentials and `RequireScopes`

**Goal:** Issue an access token for a confidential service client over HTTP Basic Auth and enforce required scopes on a Laravel for Rust route.

**Setup:** Register `OAuth2ServerServiceProvider` with `ClientCredentialsGrant` (enabled by default).

```rust
use laravel::http::{Request, Response};
use laravel::routing::Router;
use laravel_rust_oauth2_server::{
    LaravelAuthorizationServerMiddleware, LaravelResourceServerMiddleware, OAuthTokenAttributes,
    RequireScopes,
};

async fn list_invoices(req: Request) -> Response {
    let Some(attrs) = req.extension::<OAuthTokenAttributes>() else {
        return Response::new("Unauthorized");
    };
    Response::new(format!("invoices for client {}", attrs.client_id()))
}

pub fn register_routes(routes: &mut Router) {
    routes
        .post("/oauth/token", || async { Response::new("") })
        .middleware(LaravelAuthorizationServerMiddleware::new());
    routes
        .get("/api/invoices", list_invoices)
        .middleware(LaravelResourceServerMiddleware::new())
        .middleware(RequireScopes::all(["invoices:read"]));
}
```

**How it works and pitfalls:** Always place `LaravelResourceServerMiddleware` before `RequireScopes`. `LaravelResourceServerMiddleware` removes any prior `OAuthTokenAttributes` extension before validating the incoming `Authorization: Bearer` header.

## Recipe 3: Device Authorization flow (RFC 8628) for CLIs and smart TVs

**Goal:** Start a device authorization session, poll until the end user approves on another browser, and enforce `slow_down` rate limits.

**Setup:** Enable `DeviceCodeGrant` with `.with_interval_visibility(true)` and `.with_include_verification_uri_complete(true)`.

```rust
use std::sync::Arc;
use std::time::Duration;

use laravel_rust_oauth2_server::{
    AuthorizationServer, DeviceCodeGrant, InMemoryDeviceCodeRepository,
    InMemoryRefreshTokenRepository, OAuthRequest,
};
use serde_json::Value;

pub async fn device_flow(
    server: &mut AuthorizationServer,
) -> Result<(), Box<dyn std::error::Error>> {
    let device_codes = Arc::new(InMemoryDeviceCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let grant = DeviceCodeGrant::new(
        device_codes,
        refresh_tokens,
        Duration::from_secs(600),
        "https://auth.example.test/device",
        5,
    )?
    .with_interval_visibility(true)
    .with_include_verification_uri_complete(true);
    server.enable_grant_type(grant, Some(Duration::from_secs(3600)))?;

    // 1. Device requests a device_code and user_code.
    let init_resp = server
        .respond_to_device_authorization_request(
            &OAuthRequest::new("POST")
                .with_body_param("client_id", "cli-app")
                .with_body_param("scope", "read"),
        )
        .await?;
    let init: Value = serde_json::from_str(init_resp.body())?;
    let device_code = init["device_code"].as_str().ok_or("missing device_code")?;

    // 2. First poll before user approval returns authorization_pending.
    let poll_req = OAuthRequest::new("POST")
        .with_body_param("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
        .with_body_param("client_id", "cli-app")
        .with_body_param("device_code", device_code);
    let err = server.respond_to_access_token_request(&poll_req).await.unwrap_err();
    assert_eq!(err.error_type(), "authorization_pending");

    // 3. User visits verification_uri and approves the device.
    server
        .complete_device_authorization_request(device_code, "user-42", true)
        .await?;

    // 4. Next poll issues access and refresh tokens and revokes the device code.
    let token_resp = server.respond_to_access_token_request(&poll_req).await?;
    assert_eq!(token_resp.status(), 200);
    Ok(())
}
```

**How it works and pitfalls:** Polling again within `retry_interval` seconds while still pending updates `last_polled_at` and returns `slow_down`.

## Recipe 4: Custom database `AuthCodeRepository` with atomic single-use consumption

**Goal:** Implement `AuthCodeRepository` against an external database so concurrent exchanges cannot mint duplicate tokens and replays revoke previously issued tokens.

**Setup:** Override `consume_auth_code`, `record_issued_tokens`, and `issued_tokens_for_auth_code` using an atomic conditional `UPDATE` in SQL (e.g., `UPDATE oauth_auth_codes SET revoked = true WHERE id = $1 AND revoked = false`).

```rust
use laravel_rust_oauth2_server::{AuthCode, AuthCodeRepository, RepoFuture, RepositoryError};
use laravel_rust_oauth2_server::core::repositories::IssuedTokenPair;

pub struct SqlAuthCodeStore;

impl AuthCodeRepository for SqlAuthCodeStore {
    fn persist_new_auth_code<'a>(
        &'a self,
        _auth_code: &'a AuthCode,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async { Ok(()) })
    }

    fn revoke_auth_code<'a>(
        &'a self,
        _code_id: &'a str,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async { Ok(()) })
    }

    fn is_auth_code_revoked<'a>(
        &'a self,
        _code_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async { Ok(false) })
    }

    fn consume_auth_code<'a>(
        &'a self,
        _code_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        // Execute an atomic conditional update and return rows_affected == 1.
        Box::pin(async { Ok(true) })
    }

    fn record_issued_tokens<'a>(
        &'a self,
        _code_id: &'a str,
        _access_token_id: &'a str,
        _refresh_token_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async { Ok(()) })
    }

    fn issued_tokens_for_auth_code<'a>(
        &'a self,
        _code_id: &'a str,
    ) -> RepoFuture<'a, Result<Vec<IssuedTokenPair>, RepositoryError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}
```

**How it works and pitfalls:** Do not rely on separate `SELECT` followed by `UPDATE` in production multi-worker setups; an atomic conditional update ensures only one concurrent request consumes a code.

## Recipe 5: Migrating active PHP `defuse/php-encryption` refresh tokens

**Goal:** Accept existing refresh tokens and RS256 Bearer access tokens issued by PHP `league/oauth2-server` 9.5.0 during a rolling migration.

**Setup:** Provide the exact RSA private/public PEM keys and the existing `Defuse\Crypto\Key` ASCII string (or encryption password) to `OAuth2ServerConfig`.

```rust
use laravel_rust_oauth2_server::{EncryptionKey, PrivateKey};

pub fn load_php_keys(
    rsa_pem: &str,
    passphrase: Option<&str>,
    defuse_ascii: &str,
) -> Result<(PrivateKey, EncryptionKey), laravel_rust_oauth2_server::CryptoError> {
    let private_key = PrivateKey::from_pem(rsa_pem, passphrase)?;
    let encryption_key = EncryptionKey::from_defuse_ascii(defuse_ascii)?;
    Ok((private_key, encryption_key))
}
```

**How it works and pitfalls:** Both Key mode (`OAUTH2_ENCRYPTION_KEY`) and Password mode (`OAUTH2_ENCRYPTION_PASSWORD`) match `defuse/php-encryption` 2.4 v2 byte-for-byte. Legacy Defuse v1 (`aes-128-cbc`) ciphertexts are not accepted.
