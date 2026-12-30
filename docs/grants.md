# Grant types

Configure Authorization Code with PKCE, Client Credentials, Refresh Token rotation, Device Code, and opt-in legacy grants on `AuthorizationServer`.

## Authorization Code + PKCE (RFC 7636)

`AuthCodeGrant` handles `response_type=code` and `grant_type=authorization_code`.

- Public clients must send `code_challenge` with `code_challenge_method=S256` by default.
- The `plain` method is disabled by default. Call `.allow_plain_pkce(true)` only when migrating legacy clients that cannot compute SHA-256 challenges.
- Sending `code_verifier` when no `code_challenge` was bound to the authorization code returns `invalid_request` to prevent PKCE downgrade attacks.
- Authorization codes are single-use and consumed atomically during exchange. Replaying a consumed authorization code triggers `invalid_grant` and revokes access and refresh tokens previously issued from that code.

```rust
use std::sync::Arc;
use std::time::Duration;
use laravel_rust_oauth2_server::{
    AuthCodeGrant, InMemoryAuthCodeRepository, InMemoryRefreshTokenRepository,
};

let grant = AuthCodeGrant::new(
    Arc::new(InMemoryAuthCodeRepository::new()),
    Arc::new(InMemoryRefreshTokenRepository::new()),
    Duration::from_secs(300),
)?;
```

## Client Credentials (RFC 6749 Section 4.4)

`ClientCredentialsGrant` handles `grant_type=client_credentials` for machine-to-machine authentication.

- Only confidential clients (`client.is_confidential == true`) are accepted; public clients fail with HTTP 401 `invalid_client`.
- Credentials may be supplied via HTTP Basic authentication (`Authorization: Basic ...`) or form body fields (`client_id` and `client_secret`).
- Access tokens are signed with `sub = client_id` and no refresh token is issued.

## Refresh Token (RFC 6749 Section 6)

`RefreshTokenGrant` handles `grant_type=refresh_token`.

- Refresh token rotation is enabled by default (`revoke_refresh_tokens = true`), claiming the previous refresh token atomically and then revoking its access token before issuing replacements.
- Callers may request the same scopes or a narrower subset. Requesting any scope outside the original grant fails with HTTP 400 `invalid_scope`.
- Refresh tokens are bound to `client_id`. A client mismatch emits `refresh_token.client.failed` and returns `invalid_grant`.

## Device Authorization Grant (RFC 8628)

`DeviceCodeGrant` handles device authorization (`POST /oauth/device`) and token polling (`grant_type=urn:ietf:params:oauth:grant-type:device_code`).

- Generates an 80-character hex `device_code` and an 8-character `user_code` drawn uniformly from the RFC 8628 consonant alphabet `BCDFGHJKLMNPQRSTVWXZ`.
- Optional response fields `interval` and `verification_uri_complete` are controlled with `.with_interval_visibility(true)` and `.with_include_verification_uri_complete(true)`.
- Polling before user approval returns `authorization_pending`. Polling again before `retry_interval` seconds elapse updates `last_polled_at` and returns `slow_down`. Each early poll adds five seconds to the interval, up to 300 seconds.
- Call `AuthorizationServer::complete_device_authorization_request(device_code, user_id, approved)` from your verification page when the user approves or denies the request.

## Legacy grants (discouraged)

Both `PasswordGrant` and `ImplicitGrant` are ported for backwards compatibility with `league/oauth2-server` 9.5.0, but neither is enabled by default. Both are omitted from OAuth 2.1:

- **Password grant (`PasswordGrant`):** exposes end-user credentials directly to the client. Prefer Authorization Code + PKCE (`S256`).
- **Implicit grant (`ImplicitGrant`):** returns access tokens directly in redirect URI fragments (`#access_token=...`) without refresh tokens. Prefer Authorization Code + PKCE (`S256`).

Enable them only when maintaining an existing OAuth 2.0 client that cannot yet migrate.
