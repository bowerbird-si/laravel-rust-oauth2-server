# Troubleshooting

Diagnose common OAuth 2.0 protocol errors, cryptographic key loading failures, PKCE rejections, and middleware configuration issues.

## `invalid_request`: `Code challenge method must be one of S256`

- **Symptom:** Authorization requests with `code_challenge` and `code_challenge_method=plain` (or no `code_challenge_method`) fail with HTTP 400 `invalid_request`.
- **Cause:** `AuthCodeGrant` disables `plain` PKCE by default and enforces `S256`.
- **Fix:** Update the client to compute `BASE64URL(SHA256(code_verifier))` with `code_challenge_method=S256`. If you must support a legacy client temporarily, enable `.allow_plain_pkce(true)` or set `OAUTH2_ALLOW_PLAIN_PKCE=true`.

## `invalid_client` (HTTP 401) on `/oauth/authorize`

- **Symptom:** The authorization endpoint returns HTTP 401 JSON `invalid_client` instead of redirecting to the client.
- **Cause:** Either `client_id` does not exist, `redirect_uri` did not exactly match any registered URI on the client (or violated RFC 8252 loopback rules), or the client registered multiple redirect URIs and the request omitted `redirect_uri`.
- **Fix:** Register the exact redirect URI on the client. To prevent open redirects, the server never redirects error responses before validating both `client_id` and `redirect_uri`.

## `invalid_grant`: `Authorization code has been revoked`

- **Symptom:** Exchanging an authorization code fails with HTTP 400 `invalid_grant`, and previously issued tokens for that login stop working.
- **Cause:** The authorization code was already consumed once. Replaying a consumed authorization code triggers replay mitigation and revokes tokens issued from that code.
- **Fix:** Ensure the client exchanges each authorization code exactly once (check for duplicate callback renders or client retries).

## `invalid_grant`: `Cannot decrypt the refresh token`

- **Symptom:** Refreshing a token fails with `invalid_refresh_token` (`invalid_grant`).
- **Cause:** `OAUTH2_ENCRYPTION_KEY` or `OAUTH2_ENCRYPTION_PASSWORD` does not match the key used when the token was encrypted, or the ciphertext was truncated or altered.
- **Fix:** Verify every server instance shares the same Defuse v2 key (`OAUTH2_ENCRYPTION_KEY`) or password (`OAUTH2_ENCRYPTION_PASSWORD`).

## `access_denied` (HTTP 401) on protected routes

- **Symptom:** `LaravelResourceServerMiddleware` rejects a Bearer token with HTTP 401 `access_denied`.
- **Cause:** One of:
  - Missing or empty `Authorization: Bearer` header.
  - Mismatched RSA public key (`OAUTH2_PUBLIC_KEY`) vs signing private key.
  - Expired `exp` or future `nbf`/`iat` beyond `OAUTH2_JWT_LEEWAY`.
  - Token `jti` is marked revoked in `AccessTokenRepository`.
  - Token lacks `exp` while `OAUTH2_ALLOW_TOKENS_WITHOUT_EXP` is `false`.
- **Fix:** Confirm the public key matches the signing key, check server clocks (or set a small `OAUTH2_JWT_LEEWAY`), and check revocation state in `AccessTokenRepository`.

## `slow_down` (HTTP 400) during Device Code polling

- **Symptom:** Polling `/oauth/token` with `urn:ietf:params:oauth:grant-type:device_code` returns `slow_down`.
- **Cause:** The client polled again before `retry_interval` seconds elapsed since `last_polled_at`.
- **Fix:** Wait at least `interval` seconds (default 5s) between poll requests, and increase the interval by 5 seconds upon receiving `slow_down` (RFC 8628 Section 3.5).

## `CryptoError::WeakOrOversizedRsaKey` or `CryptoError::InsecurePermissions`

- **Symptom:** Boot fails when loading keys in `OAuth2ServerServiceProvider`.
- **Cause:** The RSA key is smaller than 2048 bits (or larger than 8192 bits), or the private key file on Unix is world- or group-readable outside `0400/0440/0600/0640/0660`.
- **Fix:** Generate an RSA-2048 (or RSA-4096) key and run `chmod 600 /path/to/private.key`.
