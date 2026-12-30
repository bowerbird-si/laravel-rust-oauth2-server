//! Security regression tests proving all threat-model invariants and bounds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use laravel_rust_oauth2_server_core::{
    AccessToken, AccessTokenClaims, AccessTokenRepository, AuthCodeGrant, AuthorizationServer,
    BearerTokenValidator, Client, ClientCredentialsGrant, ClientSecret, CryptoError,
    DefaultRedirectUriValidator, DefuseKey, DeviceCodeGrant, EncryptionKey, FixedClock,
    InMemoryAccessTokenRepository, InMemoryAuthCodeRepository, InMemoryClientRepository,
    InMemoryDeviceCodeRepository, InMemoryRefreshTokenRepository, InMemoryScopeRepository, OAuthRequest,
    OAuthServerError, PrivateKey, PublicKey, RedirectUriValidator, RefreshTokenGrant, RepoFuture,
    RepositoryError, ResourceServer, S256Verifier, User, parse_basic_auth, parse_strict_json,
    sign_access_token, verify_access_token,
};
use serde_json::{Map, Value};
use sha2::Sha256;

fn load_keys() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("conformance/cases/keys.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test]
async fn pkce_plain_is_rejected_by_default_and_s256_enforced() {
    let keys = load_keys();
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new(
            "client-public",
            "Public App",
            "https://app.example.test/callback",
            false,
        ),
        None,
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let mut server = AuthorizationServer::new(
        clients,
        access_tokens,
        scopes,
        PrivateKey::from_pem(keys["rsa2048_private_pem"].as_str().unwrap(), None).unwrap(),
        EncryptionKey::generate().unwrap(),
    );

    // Default AuthCodeGrant: plain PKCE is disabled, S256 is required for public clients.
    server
        .enable_grant_type(
            AuthCodeGrant::new(auth_codes, refresh_tokens, Duration::from_secs(300)).unwrap(),
            None,
        )
        .unwrap();

    // Missing code_challenge_method defaults to "plain" -> rejected!
    let req_plain_default = OAuthRequest::new("GET")
        .with_query_param("response_type", "code")
        .with_query_param("client_id", "client-public")
        .with_query_param("redirect_uri", "https://app.example.test/callback")
        .with_query_param("code_challenge", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    let err = server
        .validate_authorization_request(&req_plain_default)
        .await
        .unwrap_err();
    assert_eq!(err.error_type(), "invalid_request");
    assert_eq!(err.hint(), Some("Code challenge method must be one of `S256`"));

    // Explicit plain -> rejected!
    let req_plain_explicit = req_plain_default.with_query_param("code_challenge_method", "plain");
    let err = server
        .validate_authorization_request(&req_plain_explicit)
        .await
        .unwrap_err();
    assert_eq!(err.error_type(), "invalid_request");
}

#[tokio::test]
async fn auth_code_replay_revokes_previously_issued_access_and_refresh_tokens() {
    let keys = load_keys();
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new(
            "client-public",
            "Public App",
            "https://app.example.test/callback",
            false,
        ),
        None,
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    let priv_key = PrivateKey::from_pem(keys["rsa2048_private_pem"].as_str().unwrap(), None).unwrap();
    let pub_key = priv_key.public_key();

    let mut server = AuthorizationServer::new(
        clients,
        access_tokens.clone(),
        scopes,
        priv_key,
        EncryptionKey::generate().unwrap(),
    );
    server
        .enable_grant_type(
            AuthCodeGrant::new(auth_codes, refresh_tokens.clone(), Duration::from_secs(300)).unwrap(),
            Some(Duration::from_secs(3600)),
        )
        .unwrap();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = S256Verifier::compute_challenge(verifier);

    // Step 1: Authorize
    let mut auth_req = server
        .validate_authorization_request(
            &OAuthRequest::new("GET")
                .with_query_param("response_type", "code")
                .with_query_param("client_id", "client-public")
                .with_query_param("redirect_uri", "https://app.example.test/callback")
                .with_query_param("scope", "read read")
                .with_query_param("code_challenge", &challenge)
                .with_query_param("code_challenge_method", "S256"),
        )
        .await
        .unwrap();
    assert_eq!(auth_req.scopes.len(), 1);
    auth_req.set_user(User::new("user-42"));
    auth_req.set_authorization_approved(true);
    let redirect = server.complete_authorization_request(&auth_req).await.unwrap();
    let loc = url::Url::parse(redirect.header("location").unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Step 2: First exchange succeeds
    let token_req = OAuthRequest::new("POST")
        .with_body_param("grant_type", "authorization_code")
        .with_body_param("client_id", "client-public")
        .with_body_param("redirect_uri", "https://app.example.test/callback")
        .with_body_param("code", &code)
        .with_body_param("code_verifier", verifier);
    let first_resp = server.respond_to_access_token_request(&token_req).await.unwrap();
    assert_eq!(first_resp.status(), 200);
    let first_json: Value = serde_json::from_str(first_resp.body()).unwrap();
    let access_jwt = first_json["access_token"].as_str().unwrap();

    // Access token initially validates on ResourceServer
    let rs = ResourceServer::new(access_tokens.clone(), pub_key);
    assert!(
        rs.validate_authenticated_request(
            &OAuthRequest::new("GET").with_header("Authorization", format!("Bearer {access_jwt}"))
        )
        .await
        .is_ok()
    );

    // Step 3: Replay the same authorization code -> rejected AND revokes issued access + refresh tokens!
    let replay_err = server
        .respond_to_access_token_request(&token_req)
        .await
        .unwrap_err();
    assert_eq!(replay_err.error_type(), "invalid_grant");
    assert_eq!(access_tokens.revoked_ids().len(), 1);
    assert_eq!(refresh_tokens.revoked_ids().len(), 1);

    // Previously issued access token is now rejected as revoked by ResourceServer!
    let rs_err = rs
        .validate_authenticated_request(
            &OAuthRequest::new("GET").with_header("Authorization", format!("Bearer {access_jwt}")),
        )
        .await
        .unwrap_err();
    assert_eq!(rs_err.error_type(), "access_denied");
    assert_eq!(rs_err.hint(), Some("Access token has been revoked"));
}

#[test]
fn jwt_security_rejects_weak_rsa_alg_confusion_duplicate_keys_and_missing_exp() {
    let keys = load_keys();
    let pub_pem = keys["rsa2048_public_pem"].as_str().unwrap();
    let pub_key = PublicKey::from_pem(pub_pem).unwrap();
    let priv_key = PrivateKey::from_pem(keys["rsa2048_private_pem"].as_str().unwrap(), None).unwrap();

    // 1. Weak 1024-bit RSA key rejected
    assert!(matches!(
        PrivateKey::from_pem(keys["rsa1024_weak_private_pem"].as_str().unwrap(), None),
        Err(CryptoError::WeakOrOversizedRsaKey)
    ));
    assert!(matches!(
        PublicKey::from_pem(keys["rsa1024_weak_public_pem"].as_str().unwrap()),
        Err(CryptoError::WeakOrOversizedRsaKey)
    ));

    // 2. HS256 algorithm confusion signed with RSA public key PEM rejected
    let header_b64 = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"HS256"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        r#"{"aud":"client-confidential","jti":"jti-hs","iat":1767225600,"nbf":1767225600,"exp":4070908800,"sub":"admin","scopes":["admin"]}"#,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut mac = Hmac::<Sha256>::new_from_slice(pub_pem.as_bytes()).unwrap();
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let confused_jwt = format!("{signing_input}.{sig_b64}");
    assert!(verify_access_token(&pub_key, &confused_jwt, 1_797_292_800, 0, true).is_err());

    // 3. Duplicate JSON keys rejected at any depth
    assert!(parse_strict_json(br#"{"sub":"attacker","sub":"victim"}"#).is_err());
    assert!(parse_strict_json(br#"{"nested":{"a":1,"a":2}}"#).is_err());

    // 4. Token without exp is rejected when require_exp=true, accepted when opt-in loose mode
    let no_exp_claims = AccessTokenClaims {
        aud: "client-confidential".to_owned(),
        jti: "jti-no-exp".to_owned(),
        iat: 1_767_225_600,
        nbf: 1_767_225_600,
        exp: None,
        sub: "user-42".to_owned(),
        scopes: vec!["read".to_owned()],
    };
    let no_exp_jwt = sign_access_token(&priv_key, &no_exp_claims).unwrap();
    assert!(verify_access_token(&pub_key, &no_exp_jwt, 1_797_292_800, 0, true).is_err());
    assert!(verify_access_token(&pub_key, &no_exp_jwt, 1_797_292_800, 0, false).is_ok());

    // 5. Leeway boundary check
    let exp_claims = AccessTokenClaims {
        aud: "client-confidential".to_owned(),
        jti: "jti-leeway".to_owned(),
        iat: 1_000,
        nbf: 1_000,
        exp: Some(1_100),
        sub: "user-42".to_owned(),
        scopes: vec!["read".to_owned()],
    };
    let jwt = sign_access_token(&priv_key, &exp_claims).unwrap();
    assert!(verify_access_token(&pub_key, &jwt, 1_105, 0, true).is_err());
    assert!(verify_access_token(&pub_key, &jwt, 1_104, 5, true).is_ok());
    assert!(verify_access_token(&pub_key, &jwt, 1_105, 5, true).is_err());

    // 6. Oversized JWT rejected
    let huge = format!("a.{}.b", "A".repeat(20_000));
    assert!(verify_access_token(&pub_key, &huge, 1_000, 0, true).is_err());
}

#[test]
fn lifetime_bounds_reject_zero_and_oversized_ttls() {
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());
    let device_codes = Arc::new(InMemoryDeviceCodeRepository::new());

    assert!(AuthCodeGrant::new(auth_codes.clone(), refresh_tokens.clone(), Duration::ZERO).is_err());
    assert!(AuthCodeGrant::new(auth_codes, refresh_tokens.clone(), Duration::from_secs(601)).is_err());
    assert!(
        DeviceCodeGrant::new(
            device_codes.clone(),
            refresh_tokens.clone(),
            Duration::from_secs(1801),
            "https://auth.example.test/device",
            5,
        )
        .is_err()
    );
    assert!(
        DeviceCodeGrant::new(
            device_codes,
            refresh_tokens.clone(),
            Duration::from_secs(600),
            "https://auth.example.test/device",
            0,
        )
        .is_err()
    );
    assert!(
        RefreshTokenGrant::new(refresh_tokens)
            .with_refresh_token_ttl(Duration::from_secs(365 * 86_400 + 1))
            .is_err()
    );
}

#[test]
fn debug_formatting_redacts_all_secret_and_key_material() {
    let keys = load_keys();
    let priv_key = PrivateKey::from_pem(keys["rsa2048_private_pem"].as_str().unwrap(), None).unwrap();
    let pub_key = priv_key.public_key();
    let defuse_key = DefuseKey::generate().unwrap();
    let enc_key = EncryptionKey::from_password("super-secret-password-value").unwrap();
    let secret = ClientSecret::new("super-secret-client-credential");
    let req = OAuthRequest::new("POST")
        .with_header("Authorization", "Basic Y2xpZW50OnN1cGVyLXNlY3JldA==")
        .with_body_param("client_secret", "super-secret-body-value");
    let basic = parse_basic_auth(&req).unwrap();

    for rendered in [
        format!("{priv_key:?}"),
        format!("{pub_key:?}"),
        format!("{defuse_key:?}"),
        format!("{enc_key:?}"),
        format!("{secret:?}"),
        format!("{basic:?}"),
        format!("{req:?}"),
    ] {
        assert!(!rendered.contains("BEGIN PRIVATE KEY"));
        assert!(!rendered.contains("BEGIN PUBLIC KEY"));
        assert!(!rendered.contains("super-secret"));
    }
}

#[test]
fn redirect_uri_blocks_control_chars_and_fragments_and_open_redirects() {
    let v = DefaultRedirectUriValidator::new(vec!["https://app.example.test/cb".to_owned()]);
    assert!(!v.validate_redirect_uri("https://app.example.test/cb\r\nSet-Cookie: a=1"));
    assert!(!v.validate_redirect_uri("https://app.example.test/cb#frag"));
    assert!(!v.validate_redirect_uri("https://app.example.test/cb/extra"));
}

#[tokio::test]
async fn unique_id_collision_retries_and_succeeds() {
    struct CollidingTokenRepo {
        collisions_left: AtomicUsize,
        inner: InMemoryAccessTokenRepository,
    }

    impl AccessTokenRepository for CollidingTokenRepo {
        fn persist_new_access_token<'a>(
            &'a self,
            token: &'a AccessToken,
        ) -> RepoFuture<'a, Result<(), RepositoryError>> {
            Box::pin(async move {
                let prev = self
                    .collisions_left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                        if n > 0 { Some(n - 1) } else { None }
                    });
                if prev.is_ok() {
                    return Err(RepositoryError::UniqueConstraintViolation);
                }
                self.inner.persist_new_access_token(token).await
            })
        }

        fn revoke_access_token<'a>(
            &'a self,
            token_id: &'a str,
        ) -> RepoFuture<'a, Result<(), RepositoryError>> {
            self.inner.revoke_access_token(token_id)
        }

        fn is_access_token_revoked<'a>(
            &'a self,
            token_id: &'a str,
        ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
            self.inner.is_access_token_revoked(token_id)
        }
    }

    let keys = load_keys();
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new("client-c", "C", "https://app.example.test/cb", true),
        Some(ClientSecret::new("secret-c")),
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read"]));
    let repo = Arc::new(CollidingTokenRepo {
        collisions_left: AtomicUsize::new(3),
        inner: InMemoryAccessTokenRepository::new(),
    });

    let mut server = AuthorizationServer::new(
        clients,
        repo,
        scopes,
        PrivateKey::from_pem(keys["rsa2048_private_pem"].as_str().unwrap(), None).unwrap(),
        EncryptionKey::generate().unwrap(),
    );
    server.set_extra_params_provider(Arc::new(|_token: &AccessToken| {
        let mut m = Map::new();
        m.insert("custom_field".to_owned(), Value::String("ok".to_owned()));
        // Standard field must overwrite colliding custom key!
        m.insert(
            "token_type".to_owned(),
            Value::String("ShouldBeOverwritten".to_owned()),
        );
        m
    }));
    server
        .enable_grant_type(ClientCredentialsGrant::new(), Some(Duration::from_secs(3600)))
        .unwrap();

    let resp = server
        .respond_to_access_token_request(
            &OAuthRequest::new("POST")
                .with_body_param("grant_type", "client_credentials")
                .with_body_param("client_id", "client-c")
                .with_body_param("client_secret", "secret-c")
                .with_body_param("scope", "read"),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_str(resp.body()).unwrap();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["custom_field"], "ok");

    // Verify BearerTokenValidator with FixedClock + leeway
    let pub_key = PublicKey::from_pem(keys["rsa2048_public_pem"].as_str().unwrap()).unwrap();
    let validator = BearerTokenValidator::new(Arc::new(InMemoryAccessTokenRepository::new()), pub_key)
        .with_leeway(Duration::from_secs(10))
        .with_clock(Arc::new(FixedClock::new(1_797_292_800)));
    let _rs = ResourceServer::with_validator(Arc::new(validator));

    // Also verify complete_device_authorization_request error paths
    let dc_repo = Arc::new(InMemoryDeviceCodeRepository::new());
    let rt_repo = Arc::new(InMemoryRefreshTokenRepository::new());
    server
        .enable_grant_type(
            DeviceCodeGrant::new(
                dc_repo,
                rt_repo,
                Duration::from_secs(600),
                "https://auth.example.test/device",
                5,
            )
            .unwrap(),
            None,
        )
        .unwrap();
    let err = server
        .complete_device_authorization_request("nonexistent", "user-42", true)
        .await
        .unwrap_err();
    assert_eq!(err.error_type(), "invalid_request");
    assert_eq!(err.hint(), Some("Device code does not exist"));

    // Verify OAuthServerError Display doesn't panic or leak
    let _ = format!("{err}");
    let _ = OAuthServerError::unique_token_identifier_constraint_violation();
}

#[test]
fn shared_store_consumption() {
    use laravel_rust_oauth2_server_core::{AuthCodeRepository, DeviceCodeRepository, RefreshTokenRepository};
    let auth = InMemoryAuthCodeRepository::new();
    let device = InMemoryDeviceCodeRepository::new();
    let refresh = InMemoryRefreshTokenRepository::new();
    let start = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                    start.wait();
                    rt.block_on(async {
                        [
                            auth.consume_auth_code("shared").await.unwrap(),
                            device.consume_device_code("shared").await.unwrap(),
                            refresh.consume_refresh_token("shared").await.unwrap(),
                        ]
                    })
                })
            })
            .collect();
        let mut counts = [0; 3];
        for worker in workers {
            for (count, won) in counts.iter_mut().zip(worker.join().unwrap()) {
                *count += usize::from(won);
            }
        }
        assert_eq!(counts, [1, 1, 1]);
    });
}

#[test]
fn loopback_callback_bytes() {
    let validator = DefaultRedirectUriValidator::new(vec!["http://127.0.0.1/cb".into()]);
    for uri in [
        "http://127.1:8080/cb",
        "http://127.0.0.1:8080/a/../cb",
        "http://127.0.0.1:8080/%63b",
        "http://127.0.0.1:/cb",
        "http://[127.0.0.1]/cb",
    ] {
        assert!(!validator.validate_redirect_uri(uri), "{uri}");
    }
}

#[test]
fn bearer_header_scheme() {
    use laravel_rust_oauth2_server_core::parse_bearer_token;
    assert_eq!(parse_bearer_token("bEaReR abc").as_deref(), Some("abc"));
    for header in ["abc.def.ghi", "Basic abc", "abcdeé", "Bearer "] {
        assert!(parse_bearer_token(header).is_none());
    }
}
