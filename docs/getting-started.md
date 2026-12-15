# Getting started

Install `laravel-rust-oauth2-server`, register its service provider with your repository implementations, and protect your first Laravel for Rust route in a few minutes.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- `laravel-rust` 0.3 for the Laravel adapter, or any Rust runtime when using `laravel-rust-oauth2-server-core` directly
- An RSA-2048 (or larger) signing key pair and a 256-bit Defuse encryption key

## Installation

Until the first crates.io release is published, add the adapter directly from Git:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-oauth2-server laravel-rust-oauth2-server
```

For framework-free usage in a service or worker without Laravel for Rust:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-oauth2-server laravel-rust-oauth2-server-core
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
