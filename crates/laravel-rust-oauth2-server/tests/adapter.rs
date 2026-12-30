//! Integration tests for the Laravel for Rust adapter (`OAuth2ServerServiceProvider`,
//! `OAuth2ServerConfig`, `LaravelAuthorizationServerMiddleware`, `LaravelResourceServerMiddleware`,
//! and `RequireScopes`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use laravel::Application;
use laravel::config::Env;
use laravel::http::{Request, Response};
use laravel::testing::MakesHttpRequests;
use laravel_rust_oauth2_server::{
    AuthorizationServer, Client, ClientSecret, FixedClock, InMemoryAccessTokenRepository,
    InMemoryAuthCodeRepository, InMemoryClientRepository, InMemoryDeviceCodeRepository,
    InMemoryRefreshTokenRepository, InMemoryScopeRepository, InMemoryUserRepository,
    LaravelAuthorizationServerMiddleware, LaravelResourceServerMiddleware, OAuth2ServerConfig,
    OAuth2ServerServiceProvider, OAuthTokenAttributes, RequireScopes, ResourceServer, User,
};
use serde_json::Value;
use zeroize::Zeroizing;

fn load_keys() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("conformance/cases/keys.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn test_config(keys: &Value) -> OAuth2ServerConfig {
    let mut cfg = OAuth2ServerConfig::default();
    cfg.private_key_pem = Some(Zeroizing::new(
        keys["rsa2048_private_pem"].as_str().unwrap().to_owned(),
    ));
    cfg.public_key_pem = Some(keys["rsa2048_public_pem"].as_str().unwrap().to_owned());
    cfg.encryption_key = Some(Zeroizing::new(
        keys["defuse_key_ascii"].as_str().unwrap().to_owned(),
    ));
    cfg.default_scope = "read".to_owned();
    cfg.device_verification_uri = Some("https://auth.example.test/device".to_owned());
    cfg
}

#[test]
fn config_from_env_and_redacted_debug() {
    let keys = load_keys();
    let env: Env = [
        (
            "OAUTH2_PRIVATE_KEY",
            keys["rsa2048_private_pem"].as_str().unwrap(),
        ),
        (
            "OAUTH2_ENCRYPTION_KEY",
            keys["defuse_key_ascii"].as_str().unwrap(),
        ),
        ("OAUTH2_DEFAULT_SCOPE", "read write"),
        ("OAUTH2_ACCESS_TOKEN_TTL", "1800"),
        ("OAUTH2_ALLOW_PLAIN_PKCE", "false"),
        ("OAUTH2_REVOKE_REFRESH_TOKENS", "true"),
        ("OAUTH2_JWT_LEEWAY", "15"),
    ]
    .into_iter()
    .collect();

    let cfg = OAuth2ServerConfig::from_env(&env).unwrap();
    assert_eq!(cfg.default_scope, "read write");
    assert_eq!(cfg.access_token_ttl_secs, 1800);
    assert!(!cfg.allow_plain_pkce);
    assert!(cfg.revoke_refresh_tokens);
    assert_eq!(cfg.jwt_leeway_secs, 15);
    assert!(cfg.load_private_key().is_ok());
    assert!(cfg.load_public_key().is_ok());
    assert!(cfg.load_encryption_key().is_ok());

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    assert!(!dbg.contains(keys["defuse_key_ascii"].as_str().unwrap()));
    assert!(dbg.contains("[REDACTED]"));
}

async fn profile_handler(req: Request) -> Response {
    let attrs = req.extension::<OAuthTokenAttributes>().unwrap();
    assert!(attrs.is_client_token());
    Response::new(format!(
        "client={} user={} scopes={}",
        attrs.client_id(),
        attrs.user_id(),
        attrs.scopes().join(",")
    ))
}

#[tokio::test]
async fn service_provider_and_laravel_middleware_end_to_end() {
    let keys = load_keys();
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new(
            "app-client",
            "App Client",
            "https://app.example.test/callback",
            true,
        ),
        Some(ClientSecret::new("app-secret")),
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read", "write"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());
    let users = Arc::new(InMemoryUserRepository::new());
    users.insert("jane@example.test", "secret-pw", User::new("user-42"));
    let device_codes = Arc::new(InMemoryDeviceCodeRepository::new());

    let provider = OAuth2ServerServiceProvider::new(clients, access_tokens, scopes)
        .with_config(test_config(&keys))
        .with_auth_code_grant(auth_codes, refresh_tokens.clone())
        .with_device_code_grant(device_codes, refresh_tokens.clone())
        .with_legacy_password_grant(users, refresh_tokens)
        .with_clock(Arc::new(FixedClock::new(1_797_292_800)));

    let app = Application::configure()
        .replace_env(
            [
                ("APP_KEY", "01234567890123456789012345678901"),
                ("APP_ENV", "testing"),
            ]
            .into_iter()
            .collect(),
        )
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.routes(|r| {
                r.post("/oauth/token", || async { Response::new("") })
                    .middleware(LaravelAuthorizationServerMiddleware::new());
                r.get("/api/profile", profile_handler)
                    .middleware(LaravelResourceServerMiddleware::new())
                    .middleware(RequireScopes::all(["read"]));
                r.get("/api/admin", || async { Response::new("secret") })
                    .middleware(LaravelResourceServerMiddleware::new())
                    .middleware(RequireScopes::all(["admin"]));
            });
        })
        .create();

    // Verify both singletons resolve cleanly from the Laravel container.
    app.scope(async || {
        assert!(laravel::resolve::<AuthorizationServer>().await.is_ok());
        assert!(laravel::resolve::<ResourceServer>().await.is_ok());
    })
    .await;

    for data in [r#"{"scope":["read"]}"#, r#"{"scope":{}}"#, "{"] {
        let resp = app
            .post("/oauth/token")
            .header("content-type", "application/json")
            .body(data)
            .await;
        assert_eq!(resp.status(), 400);
        assert!(resp.text().contains("invalid_request"));
    }
    // 1. Issue a client_credentials token through LaravelAuthorizationServerMiddleware.
    let token_resp = app
        .post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=app-client&client_secret=app-secret&scope=read")
        .await;
    assert_eq!(token_resp.status(), 200);
    assert_eq!(token_resp.header("cache-control"), Some("no-store"));
    let body: Value = serde_json::from_str(&token_resp.text()).unwrap();
    let jwt = body["access_token"].as_str().unwrap();

    // 2. Access protected route with valid Bearer token and matching scope -> 200.
    let ok_resp = app
        .get("/api/profile")
        .header("authorization", format!("Bearer {jwt}"))
        .await;
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(ok_resp.text(), "client=app-client user=app-client scopes=read");

    // 3. Access route requiring missing scope -> 403 access_denied.
    let forbidden_resp = app
        .get("/api/admin")
        .header("authorization", format!("Bearer {jwt}"))
        .await;
    assert_eq!(forbidden_resp.status(), 403);
    let forbidden_json: Value = serde_json::from_str(&forbidden_resp.text()).unwrap();
    assert_eq!(forbidden_json["error"], "access_denied");

    // 4. Access protected route without Authorization header -> 401 access_denied.
    let unauth_resp = app.get("/api/profile").await;
    assert_eq!(unauth_resp.status(), 401);
    let unauth_json: Value = serde_json::from_str(&unauth_resp.text()).unwrap();
    assert_eq!(unauth_json["error"], "access_denied");

    // 5. Invalid client credentials on token endpoint -> 401 invalid_client.
    let bad_resp = app
        .post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=app-client&client_secret=wrong")
        .await;
    assert_eq!(bad_resp.status(), 401);
    let bad_json: Value = serde_json::from_str(&bad_resp.text()).unwrap();
    assert_eq!(bad_json["error"], "invalid_client");
}

#[tokio::test]
async fn provider_configuration_at_boot() {
    for parse_error in [true, false] {
        let mut provider = OAuth2ServerServiceProvider::new(
            Arc::new(InMemoryClientRepository::new()),
            Arc::new(InMemoryAccessTokenRepository::new()),
            Arc::new(InMemoryScopeRepository::from_identifiers(["read"])),
        );
        if !parse_error {
            let mut cfg = test_config(&load_keys());
            cfg.encryption_key = None;
            provider = provider.with_config(cfg);
        }
        let app = Application::configure()
            .replace_env(
                [
                    ("APP_ENV", "testing"),
                    ("APP_KEY", "01234567890123456789012345678901"),
                    ("OAUTH2_ACCESS_TOKEN_TTL", "invalid"),
                ]
                .into_iter()
                .collect(),
            )
            .with_providers(|providers| {
                providers.add(provider);
            })
            .create();
        let err = app.boot().await.unwrap_err().to_string();
        assert!(
            err.contains(if parse_error {
                "OAUTH2_ACCESS_TOKEN_TTL"
            } else {
                "encryption key"
            }),
            "{err}"
        );
    }
}

#[tokio::test]
async fn verification_only_boot() {
    for mode in ["verify", "issue", "missing_repositories", "disabled"] {
        let access = Arc::new(InMemoryAccessTokenRepository::new());
        let provider = match mode {
            "verify" => OAuth2ServerServiceProvider::verification_only(access),
            "missing_repositories" => {
                OAuth2ServerServiceProvider::verification_only(access).with_client_credentials_grant(true)
            }
            _ => OAuth2ServerServiceProvider::new(
                Arc::new(InMemoryClientRepository::new()),
                access,
                Arc::new(InMemoryScopeRepository::from_identifiers(["read"])),
            )
            .with_client_credentials_grant(mode == "issue"),
        };
        let keys = load_keys();
        let app = Application::configure()
            .replace_env(
                [
                    ("APP_ENV", "testing"),
                    ("APP_KEY", "01234567890123456789012345678901"),
                    ("OAUTH2_PUBLIC_KEY", keys["rsa2048_public_pem"].as_str().unwrap()),
                ]
                .into_iter()
                .collect(),
            )
            .with_providers(|providers| {
                providers.add(provider);
            })
            .create();
        match mode {
            "issue" => assert!(app.boot().await.unwrap_err().to_string().contains("private key")),
            "missing_repositories" => {
                assert!(app.boot().await.unwrap_err().to_string().contains("repositories"))
            }
            _ => {
                app.boot().await.unwrap();
            }
        }
    }
}
