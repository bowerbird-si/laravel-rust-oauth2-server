# Migrating from PHP

Map `league/oauth2-server` 9.5.0 classes, repository interfaces, middleware, and configuration defaults to `laravel-rust-oauth2-server`, including every deliberate difference.

## Class and interface mapping

| PHP (`league/oauth2-server` 9.5.0) | Rust (`laravel-rust-oauth2-server`) |
| --- | --- |
| `AuthorizationServer` | `AuthorizationServer` |
| `ResourceServer` | `ResourceServer` |
| `AuthorizationValidators\BearerTokenValidator` | `BearerTokenValidator` |
| `CryptKey` | `PrivateKey` / `PublicKey` |
| `Defuse\Crypto\Key` / `string` encryption key | `DefuseKey` / `EncryptionKey` |
| `Grant\AuthCodeGrant` | `AuthCodeGrant` |
| `Grant\ClientCredentialsGrant` | `ClientCredentialsGrant` |
| `Grant\RefreshTokenGrant` | `RefreshTokenGrant` |
| `Grant\DeviceCodeGrant` | `DeviceCodeGrant` |
| `Grant\PasswordGrant` | `PasswordGrant` (opt-in legacy) |
| `Grant\ImplicitGrant` | `ImplicitGrant` (opt-in legacy) |
| `RedirectUriValidators\RedirectUriValidator` | `DefaultRedirectUriValidator` |
| `CodeChallengeVerifiers\S256Verifier` / `PlainVerifier` | `S256Verifier` / `PlainVerifier` |
| `Exception\OAuthServerException` | `OAuthServerError` |
| `Middleware\AuthorizationServerMiddleware` | `AuthorizationServerMiddleware` / `LaravelAuthorizationServerMiddleware` |
| `Middleware\ResourceServerMiddleware` | `ResourceServerMiddleware` / `LaravelResourceServerMiddleware` |
| `Repositories\*RepositoryInterface` | `*Repository` async traits (`ClientRepository`, `ScopeRepository`, `AccessTokenRepository`, `AuthCodeRepository`, `RefreshTokenRepository`, `UserRepository`, `DeviceCodeRepository`) |
| `RequestEvent::*` | `OAuthEvent` and `EVENT_*` constants |

## Before and after

PHP (`league/oauth2-server`):

```php
$server = new AuthorizationServer(
    $clientRepository,
    $accessTokenRepository,
    $scopeRepository,
    new CryptKey('file:///path/to/private.key', $passphrase),
    Key::loadFromAsciiSafeString($defuseKeyAscii)
);
$grant = new AuthCodeGrant($authCodeRepository, $refreshTokenRepository, new DateInterval('PT10M'));
$server->enableGrantType($grant, new DateInterval('PT1H'));
```

Rust (`laravel-rust-oauth2-server`):

```rust
use std::sync::Arc;
use std::time::Duration;
use laravel_rust_oauth2_server::{
    AuthCodeGrant, AuthorizationServer, EncryptionKey, PrivateKey,
};

let private_key = PrivateKey::from_file("/path/to/private.key", passphrase, true)?;
let encryption_key = EncryptionKey::from_defuse_ascii(&defuse_key_ascii)?;

let mut server = AuthorizationServer::new(
    client_repo,
    access_token_repo,
    scope_repo,
    private_key,
    encryption_key,
);
let grant = AuthCodeGrant::new(auth_code_repo, refresh_token_repo, Duration::from_secs(600))?;
server.enable_grant_type(grant, Some(Duration::from_secs(3600)))?;
```

## Deliberate differences from PHP

1. **PKCE `plain` disabled by default (`validator.pkce_plain`):**
   - `AuthCodeGrant` enables only `S256` by default so public clients use SHA-256 PKCE challenges.
   - To accept legacy clients using `code_challenge_method=plain` (or omitting `code_challenge_method`), call `AuthCodeGrant::allow_plain_pkce(true)` or set `OAUTH2_ALLOW_PLAIN_PKCE=true`.
2. **Access token `exp` required by default:**
   - `BearerTokenValidator` rejects JWTs missing an `exp` claim by default.
   - To accept legacy `exp`-less JWTs during migration, call `BearerTokenValidator::allow_tokens_without_exp(true)` or set `OAUTH2_ALLOW_TOKENS_WITHOUT_EXP=true`.
3. **Authorization code replay revokes issued tokens:**
   - Replaying a previously consumed authorization code returns `invalid_grant` and revokes any access and refresh tokens recorded for that authorization code.
4. **Bounded lifetimes and RSA-2048 minimum:**
   - Token and code TTLs must be at least 1 second and within `LifetimeBounds`.
   - RSA keys smaller than 2048 bits or larger than 8192 bits are rejected with `CryptoError::WeakOrOversizedRsaKey`.
5. **Async repository traits:**
   - All repository methods return `RepoFuture<'a, Result<T, RepositoryError>>` for non-blocking database and cache access without ORM coupling.

## Wire compatibility during migration

- **Access tokens:** RS256 JWTs signed by PHP `league/oauth2-server` 9.5.0 verify directly in Rust `ResourceServer`, and RS256 JWTs signed by Rust verify in PHP `ResourceServer`.
- **Auth codes and refresh tokens:** Encrypted payloads use the exact `defuse/php-encryption` 2.4 v2 format (`0xDE 0xF5 0x02 0x00`), so in-flight authorization codes and active refresh tokens issued by PHP exchange and rotate directly in Rust without invalidating user sessions.

## Request and token boundaries

- Loopback redirects may vary only in the numeric port. Register a literal HTTP loopback address and preserve the path and query bytes.
- Device polling adds five seconds to the interval on each early poll, up to 300 seconds. A denied code is revoked.
- Authorization codes, approved device codes and rotating refresh tokens require an atomic claim in the repository.

A JWT expires at `exp` plus any configured leeway. Authorization codes, device codes and refresh tokens remain valid through their expiry second, matching the PHP grant checks. Use the same clock for issuance and validation.

Like league/oauth2-server 9.5.0, this package validates bearer tokens locally and checks revocation in the repository. It does not expose an RFC 7662 introspection endpoint.

The resource server requires the `Bearer` scheme and an `exp` claim by default. PHP also accepts a bare signed JWT and allows a missing `exp`. For legacy tokens without `exp`, use `allow_tokens_without_exp(true)`.

## Device decisions and token history

Only the first decision on a pending, unexpired device code counts. Polls cannot overwrite consent. PHP 9.5.0 permits replacing decisions. The encrypted payload format stays the same. Import token history separately if replay must revoke descendants created by another issuer. A refresh token without history starts a family on first rotation. See [storage requirements](security.md).
