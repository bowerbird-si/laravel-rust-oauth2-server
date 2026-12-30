# laravel-rust-oauth2-server

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-oauth2-server/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-oauth2-server/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-oauth2-server?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-oauth2-server) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-oauth2-server?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-oauth2-server) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20125%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Rust port of [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server): OAuth 2.0 authorization and resource server for Laravel for Rust.

It implements Authorization Code + PKCE (RFC 7636), Client Credentials, Refresh Token rotation, Device Code (RFC 8628), opt-in legacy Password and Implicit grants, RS256 Resource Server validation, `defuse/php-encryption` v2 payload compatibility, ORM-agnostic repository traits, lifecycle events, and Laravel / PSR-7-style middleware, verified against 125 PHP 8.5 fixtures.

**Status:** 0.1.0 (alpha).

## Quick start

See the [complete Laravel 0.7 example](crates/laravel-rust-oauth2-server/tests/adapter.rs) for route registration, token issuance and a protected request.

```toml
[dependencies]
laravel-rust-oauth2-server = "0.1"
getrandom = { version = "0.4", features = ["sys_rng"] }
pkcs8 = { version = "0.11", features = ["pem"] }
rsa = { version = "0.10", features = ["getrandom"] }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
url = "2"
```

```rust
use std::sync::Arc;
use std::time::Duration;

use laravel_rust_oauth2_server::{
    AuthCodeGrant, AuthorizationServer, Client, EncryptionKey, InMemoryAccessTokenRepository,
    InMemoryAuthCodeRepository, InMemoryClientRepository, InMemoryRefreshTokenRepository,
    InMemoryScopeRepository, OAuthRequest, PrivateKey, RefreshTokenGrant, ResourceServer,
    S256Verifier, User,
};
use pkcs8::EncodePrivateKey;
use rsa::PrivateKey as RsaPrivateKey;
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rsa_key = RsaPrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let pem = rsa_key.to_pkcs8_pem(pkcs8::LineEnding::LF)?;
    let private_key = PrivateKey::from_pem(&pem, None)?;
    let public_key = private_key.public_key();
    let encryption_key = EncryptionKey::generate()?;

    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new("demo-spa", "Demo SPA", "https://app.example.test/callback", false),
        None,
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read", "write"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let mut auth_server = AuthorizationServer::new(
        clients,
        access_tokens.clone(),
        scopes,
        private_key,
        encryption_key,
    );
    auth_server.enable_grant_type(
        AuthCodeGrant::new(auth_codes, refresh_tokens.clone(), Duration::from_secs(300))?,
        Some(Duration::from_secs(3600)),
    )?;
    auth_server.enable_grant_type(
        RefreshTokenGrant::new(refresh_tokens),
        Some(Duration::from_secs(3600)),
    )?;

    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = S256Verifier::compute_challenge(code_verifier);
    let mut auth_request = auth_server
        .validate_authorization_request(
            &OAuthRequest::new("GET")
                .with_query_param("response_type", "code")
                .with_query_param("client_id", "demo-spa")
                .with_query_param("redirect_uri", "https://app.example.test/callback")
                .with_query_param("scope", "read write")
                .with_query_param("state", "xyz")
                .with_query_param("code_challenge", &code_challenge)
                .with_query_param("code_challenge_method", "S256"),
        )
        .await?;
    auth_request.set_user(User::new("user-42"));
    auth_request.set_authorization_approved(true);

    let redirect = auth_server.complete_authorization_request(&auth_request).await?;
    let location = redirect.header("location").ok_or("missing location")?;
    let code = url::Url::parse(location)?
        .query_pairs()
        .find(|(k, _)| k == "code")
        .ok_or("missing code")?
        .1
        .into_owned();

    let token_response = auth_server
        .respond_to_access_token_request(
            &OAuthRequest::new("POST")
                .with_body_param("grant_type", "authorization_code")
                .with_body_param("client_id", "demo-spa")
                .with_body_param("redirect_uri", "https://app.example.test/callback")
                .with_body_param("code", &code)
                .with_body_param("code_verifier", code_verifier),
        )
        .await?;
    let tokens: Value = serde_json::from_str(token_response.body())?;
    let access_token = tokens["access_token"].as_str().ok_or("missing access_token")?;

    let resource_server = ResourceServer::new(access_tokens, public_key);
    let validated = resource_server
        .validate_authenticated_request(
            &OAuthRequest::new("GET")
                .with_header("Authorization", format!("Bearer {access_token}")),
        )
        .await?;
    let attrs = validated.oauth_attributes().ok_or("missing attributes")?;
    println!(
        "Authenticated user={} client={} scopes={:?}",
        attrs.user_id, attrs.client_id, attrs.scopes
    );
    Ok(())
}
```

The same program is [`crates/laravel-rust-oauth2-server/examples/quickstart.rs`](crates/laravel-rust-oauth2-server/examples/quickstart.rs); CI builds and runs it.

## PHP parity

<!-- kit:parity -->
Follows [league/oauth2-server](https://github.com/thephpleague/oauth2-server) 9.5.0 (commit `afdb62ecc19b`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 34 | 29 | 5 | 0 | 125 | 2026-12-30 |

Fixtures are generated by PHP itself: PHP 8.5, defuse/php-encryption v2.4.0, laminas/laminas-diactoros 3.10.1, lcobucci/jwt 5.7.0, league/event 3.0.3, league/oauth2-server 9.5.0, league/uri 7.10.1.

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-rust-oauth2-server/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- Only the first decision on a pending, unexpired device code counts. Polls cannot overwrite consent.

- The resource server requires the `Bearer` scheme and an `exp` claim by default. PHP also accepts a bare signed JWT and allows a missing `exp`. For legacy tokens without `exp`, use `allow_tokens_without_exp(true)`.

- Loopback redirects may vary only in the numeric port. Register a literal HTTP loopback address and preserve the path and query bytes.
- Device polling adds five seconds to the interval on each early poll, up to 300 seconds. A denied code is revoked.
- Authorization codes, approved device codes and rotating refresh tokens require an atomic claim in the repository.

- **PKCE `plain` is disabled by default (`validator.pkce_plain`):** `AuthCodeGrant` accepts `S256` by default so public clients use SHA-256 challenges. Call `AuthCodeGrant::allow_plain_pkce(true)` (or set `OAUTH2_ALLOW_PLAIN_PKCE=true`) to enable PHP's default `PlainVerifier`.
- **Single-use authorization codes with replay revocation:** Authorization codes are consumed atomically during exchange; replaying a consumed code revokes tokens previously issued from that code and returns `invalid_grant`.
- **Bounded lifetimes and RSA-2048 minimum:** `LifetimeBounds` rejects zero or excessively long TTLs, and RSA keys must be between 2048 and 8192 bits.
- **Async repository traits:** All seven repository traits are async (`RepoFuture`) and framework-free with no ORM coupling.
- **Legacy grants are opt-in:** `PasswordGrant` and `ImplicitGrant` are ported for compatibility but documented as discouraged per OAuth 2.1 and never enabled by default.

## Installation and configuration

See the [guide](docs/index.md) and [configuration reference](docs/configuration.md).

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-oauth2-server` | `laravel-rust` 0.7 | 0.7.0 | 0.7.0 | 1.99 |
| `laravel-rust-oauth2-server-core` | none | — | — | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
23 tests · 125 PHP fixtures · 4 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-oauth2-server`](https://github.com/bowerbird-si/laravel-go-oauth2-server): the Go version of this package.
- [`laravel-rust-jwt-auth`](https://github.com/bowerbird-si/laravel-rust-jwt-auth): JWT authentication guard, refresh rotation, and blacklist storage.
- [`laravel-rust-oidc`](https://github.com/bowerbird-si/laravel-rust-oidc): openID Connect 1.0 client, JWKS verification, and discovery.
- [`laravel-rust-mcp-oauth`](https://github.com/bowerbird-si/laravel-rust-mcp-oauth) ([docs](https://oss.bowerbird.si/mcp-oauth/)): OAuth 2.1 authorization server for MCP servers in Laravel for Rust.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new features. Contributions written with AI coding agents are welcome too; please say what you checked. Run `scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't sure, open an issue first.

## Credits

Based on [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server) (MIT) and [`defuse/php-encryption`](https://github.com/defuse/php-encryption) (MIT) for encrypted payload wire compatibility. Their licence notices are in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
