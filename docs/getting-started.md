# Getting started

Install `laravel-rust-oauth2-server`, register its service provider with your repository implementations, and protect your first Laravel for Rust route in a few minutes.

See the [runnable Laravel example](cookbook.md#run-the-laravel-07-example) for a complete in-memory request cycle.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- `laravel-rust` 0.7 for the Laravel adapter, or any Rust runtime when using `laravel-rust-oauth2-server-core` directly
- For issuing tokens, an RSA-2048 (or larger) signing key pair and a 256-bit Defuse encryption key

## Verify tokens issued by another service

Set `OAUTH2_PUBLIC_KEY` to the issuer's public PEM or `OAUTH2_PUBLIC_KEY_PATH` to its file path. Pass an `Arc<dyn AccessTokenRepository>` that can check revocation against the issuer's store.

```rust
let provider = OAuth2ServerServiceProvider::verification_only(access_tokens);
let app = Application::configure()
    .with_providers(|providers| {
        providers.add(provider);
    })
    .create();
```

This registers only `ResourceServer`. Use the resource middleware on protected routes. Leave the private key and encryption key on the issuing service. The regular `new` constructor enables client credentials by default.

## Installation

Add the Laravel adapter.

```shellscript
cargo add laravel-rust-oauth2-server
```

For framework-free usage in a service or worker without Laravel for Rust:

```shellscript
cargo add laravel-rust-oauth2-server-core
```

## Register the service provider

Wire `OAuth2ServerServiceProvider` with your repository trait implementations (no ORM coupling is required) and attach `LaravelAuthorizationServerMiddleware` and `LaravelResourceServerMiddleware` to routes:

```rust
use std::sync::Arc;

use laravel::Application;
use laravel::http::{Request, Response};
use laravel_rust_oauth2_server::{
    Client, ClientSecret, InMemoryAccessTokenRepository, InMemoryAuthCodeRepository,
    InMemoryClientRepository, InMemoryRefreshTokenRepository, InMemoryScopeRepository,
    LaravelAuthorizationServerMiddleware, LaravelResourceServerMiddleware, OAuth2ServerConfig,
    OAuth2ServerServiceProvider, OAuthTokenAttributes, RequireScopes,
};

async fn profile(req: Request) -> Response {
    let Some(attrs) = req.extension::<OAuthTokenAttributes>() else {
        return Response::new("Unauthorized");
    };
    Response::new(format!(
        "client={} user={} scopes={}",
        attrs.client_id(),
        attrs.user_id(),
        attrs.scopes().join(",")
    ))
}

pub fn build_app(config: OAuth2ServerConfig) -> Application {
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new("app-client", "App", "https://app.example.test/callback", true),
        Some(ClientSecret::new("synthetic-secret")),
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read", "write"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let provider = OAuth2ServerServiceProvider::new(clients, access_tokens, scopes)
        .with_config(config)
        .with_auth_code_grant(auth_codes, refresh_tokens);

    Application::configure()
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.routes(|routes| {
                routes
                    .post("/oauth/token", || async { Response::new("") })
                    .middleware(LaravelAuthorizationServerMiddleware::new());
                routes
                    .get("/api/profile", profile)
                    .middleware(LaravelResourceServerMiddleware::new())
                    .middleware(RequireScopes::all(["read"]));
            });
        })
        .create()
}
```

For a self-contained runnable program covering Authorization Code + PKCE (`S256`), token exchange, and Bearer verification, see [`crates/laravel-rust-oauth2-server/examples/quickstart.rs`](../crates/laravel-rust-oauth2-server/examples/quickstart.rs).

## Next

- Review all six OAuth 2.0 flows in [Grant types](grants.md).
- Replace the in-memory stores with your database layer using [Repositories and middleware](repositories-and-middleware.md).
- Configure keys, TTLs, and `OAUTH2_*` variables in [Configuration](configuration.md).

## Distinguish machine and user access

Client credentials put the client ID in the subject, as in PHP. `is_client_token()` checks whether those IDs match. Keep client and user IDs in separate namespaces. If they can overlap, equality cannot establish the grant type. Check trusted issuance records before authorizing a user action.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.

When any grant is enabled, boot checks the signing, verification and encryption settings and the repositories needed for issuance. Prefer form-encoded requests. The Laravel adapter rejects malformed JSON and arrays, objects and null parameter values with `invalid_request`.
