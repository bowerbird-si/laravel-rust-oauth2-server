# Repositories and middleware

Implement the ORM-agnostic repository traits, subscribe to OAuth lifecycle events, and protect routes with Laravel or PSR-7-style middleware.

## Repository traits

Every persistence boundary is a framework-free async trait returning `RepoFuture<'a, Result<T, RepositoryError>>` so you can back the server with SQL, Redis, or any custom store without ORM coupling:

| Trait | PHP equivalent | Responsibilities |
| --- | --- | --- |
| `ClientRepository` | `ClientRepositoryInterface` | Look up clients by ID and verify confidential client secrets in constant time |
| `ScopeRepository` | `ScopeRepositoryInterface` | Validate scope identifiers and finalize granted scopes per client and grant |
| `AccessTokenRepository` | `AccessTokenRepositoryInterface` | Persist issued tokens, revoke by `jti`, and check revocation status |
| `AuthCodeRepository` | `AuthCodeRepositoryInterface` | Persist and atomically consume (`consume_auth_code`) |
| `RefreshTokenRepository` | `RefreshTokenRepositoryInterface` | Persist, atomically consume on rotation (`consume_refresh_token`), and check revocation status |
| `UserRepository` | `UserRepositoryInterface` | Validate username/password credentials for the legacy Password grant |
| `DeviceCodeRepository` | `DeviceCodeRepositoryInterface` | Atomically consume approved codes with `consume_device_code`. Persist, update poll timestamps and user decisions, and revoke RFC 8628 device codes |

When an identifier collides with an existing row, return `Err(RepositoryError::UniqueConstraintViolation)`. `AuthorizationServer` automatically retries random ID generation up to 10 times before returning HTTP 500 `access_token_duplicate`.

Thread-safe `InMemory*Repository` implementations ship in `laravel-rust-oauth2-server-core` for unit tests and prototypes.

## Lifecycle events

Subscribe to server events through `AuthorizationServer::emitter()`:

| Event constant | Event string | Emitted when |
| --- | --- | --- |
| `EVENT_CLIENT_AUTHENTICATION_FAILED` | `client.authentication.failed` | Unknown client, invalid secret, or unregistered redirect URI |
| `EVENT_USER_AUTHENTICATION_FAILED` | `user.authentication.failed` | Invalid user credentials or unknown device code |
| `EVENT_REFRESH_TOKEN_CLIENT_FAILED` | `refresh_token.client.failed` | Refresh token presented by a different client |
| `EVENT_ACCESS_TOKEN_ISSUED` | `access_token.issued` | New access token persisted and signed |
| `EVENT_REFRESH_TOKEN_ISSUED` | `refresh_token.issued` | New refresh token persisted |

```rust
use laravel_rust_oauth2_server::{EVENT_ACCESS_TOKEN_ISSUED, OAuthEvent};

server.emitter().add_listener(EVENT_ACCESS_TOKEN_ISSUED, |event: &OAuthEvent| {
    if let OAuthEvent::AccessTokenIssued { access_token, .. } = event {
        let _ = (&access_token.id, &access_token.client.id);
    }
});
```

## Middleware

### Laravel for Rust middleware

- `LaravelAuthorizationServerMiddleware`: handles `POST /oauth/token`, loads form or JSON input, runs `AuthorizationServer::respond_to_access_token_request`, and returns the HTTP 200 JSON response or rendered `OAuthServerError` response.
- `LaravelResourceServerMiddleware`: clears any stale `OAuthTokenAttributes`, validates `Authorization: Bearer <jwt>` through `ResourceServer`, attaches verified `OAuthTokenAttributes` to request extensions, and returns HTTP 401 `access_denied` on failure.
- `RequireScopes::all(["read", "write"])`: verifies that `OAuthTokenAttributes` contains every required scope, returning HTTP 403 `access_denied` if any scope is absent.

### Framework-free PSR-7-style middleware

In `laravel-rust-oauth2-server-core`, `AuthorizationServerMiddleware` and `ResourceServerMiddleware` operate directly on `OAuthRequest` and `OAuthResponse` without depending on Laravel or Axum.

## Shared storage

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `record_issued_tokens` and `close_family` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `revoke_family_on_reuse(true)` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `decide_device_code` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `poll_device_code` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.
