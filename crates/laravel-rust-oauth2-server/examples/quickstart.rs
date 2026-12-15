//! End-to-end quick start: Authorization Code + PKCE (`S256`), token exchange,
//! `ResourceServer` Bearer verification, and refresh token rotation.

use std::sync::Arc;
use std::time::Duration;

use laravel_rust_oauth2_server::{
    AuthCodeGrant, AuthorizationServer, Client, EncryptionKey, InMemoryAccessTokenRepository,
    InMemoryAuthCodeRepository, InMemoryClientRepository, InMemoryRefreshTokenRepository,
    InMemoryScopeRepository, OAuthRequest, PrivateKey, RefreshTokenGrant, ResourceServer, S256Verifier, User,
};
use pkcs8::EncodePrivateKey;
use rsa::PrivateKey as RsaPrivateKey;
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate a synthetic RSA-2048 signing key and Defuse v2 encryption key.
    let rsa_key = RsaPrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let pem = rsa_key.to_pkcs8_pem(pkcs8::LineEnding::LF)?;
    let private_key = PrivateKey::from_pem(&pem, None)?;
    let public_key = private_key.public_key();
    let encryption_key = EncryptionKey::generate()?;

    // 2. Wire ORM-agnostic repositories.
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(
        Client::new("demo-spa", "Demo SPA", "https://app.example.test/callback", false),
        None,
    );
    let scopes = Arc::new(InMemoryScopeRepository::from_identifiers(["read", "write"]));
    let access_tokens = Arc::new(InMemoryAccessTokenRepository::new());
    let auth_codes = Arc::new(InMemoryAuthCodeRepository::new());
    let refresh_tokens = Arc::new(InMemoryRefreshTokenRepository::new());

    // 3. Configure AuthorizationServer with Authorization Code + PKCE and Refresh Token grants.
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

    // 4. Authorize a public client using PKCE S256.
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

    // 5. Exchange the authorization code for an RS256 access token and Defuse-encrypted refresh token.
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

    // 6. Verify the Bearer JWT on ResourceServer.
    let resource_server = ResourceServer::new(access_tokens, public_key);
    let validated = resource_server
        .validate_authenticated_request(
            &OAuthRequest::new("GET").with_header("Authorization", format!("Bearer {access_token}")),
        )
        .await?;
    let attrs = validated.oauth_attributes().ok_or("missing attributes")?;
    println!(
        "Authenticated user={} client={} scopes={:?}",
        attrs.user_id, attrs.client_id, attrs.scopes
    );

    Ok(())
}
