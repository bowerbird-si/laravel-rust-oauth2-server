# Security

Understand the security boundaries `laravel-rust-oauth2-server` enforces by default and the controls your application must still provide.

## What this package enforces

- **Exact redirect URI matching:** Redirect URIs are compared byte-for-byte against pre-registered client URIs. Prefix matching, wildcard matching, fragments (`#`), and control characters are rejected. Dynamic ports are allowed strictly for RFC 8252 Section 7.3 loopback URIs (`http://127.0.0.1` and `http://[::1]` only).
- **No open redirects in error responses:** `AuthorizationServer::validate_authorization_request` validates `client_id` and `redirect_uri` before any scope or PKCE check, and never redirects errors to an unvalidated URI.
- **PKCE `S256` default:** Public clients must provide a valid RFC 7636 `code_challenge` using `S256`. `plain` is disabled by default and requires explicit opt-in (`allow_plain_pkce(true)`). Sending `code_verifier` without a stored `code_challenge` is rejected to stop PKCE downgrade attacks.
- **Constant-time comparisons:** Client secrets (in `InMemoryClientRepository`), PKCE verifiers (`S256Verifier` and `PlainVerifier`), Defuse key checksums, and Defuse HMAC-SHA256 tags are verified in constant time.
- **Single-use authorization codes with replay revocation:** Authorization codes are consumed atomically on exchange; replaying a consumed code revokes access and refresh tokens previously issued from that code and fails with `invalid_grant`.
- **Refresh token rotation:** Refreshing revokes the previous access token and (by default) the previous refresh token, enforces client binding, and forbids scope escalation.
- **Pinned JWT verification:** `BearerTokenValidator` pins `RS256` only, rejects `alg: none`, symmetric `HS*` confusion, embedded `jwk`/`jku`/`x5u`/`x5c` headers, `crit` headers, duplicate JSON keys at any nesting depth, oversized tokens (>16 KiB), and RSA keys below 2048 bits. `exp` is required by default.
- **Authenticated encryption:** Auth codes and refresh tokens use Encrypt-then-MAC (`defuse/php-encryption` v2: AES-256-CTR + HMAC-SHA256 + HKDF-SHA256), rejecting tampered ciphertexts before decryption.
- **Bounded lifetimes:** Zero and excessively long TTLs are rejected at configuration time by `LifetimeBounds`.
- **Device polling rate limits:** `DeviceCodeGrant` tracks `last_polled_at` and returns `slow_down` when clients poll faster than `retry_interval`.
- **Redacted secrets and zeroized memory:** Keys, passphrases, secrets, and token strings are redacted in `Debug` output, omitted from error messages, and zeroized on drop. Both crates forbid `unsafe` code.

## What your application must still do

- **Serve all OAuth endpoints over HTTPS** (TLS) so authorization codes, client secrets, refresh tokens, and Bearer JWTs cannot be intercepted in transit.
- **Use atomic persistence in custom repositories:** Implement `AuthCodeRepository::consume_auth_code`, `DeviceCodeRepository::consume_device_code` and `RefreshTokenRepository::consume_refresh_token` with atomic conditional database updates (or Redis Lua/CAS) in multi-worker deployments.
- **Protect the user consent form against CSRF and clickjacking** (`SameSite` session cookies, CSRF tokens, `X-Frame-Options` / `frame-ancestors`).
- **Apply HTTP rate limits** to `/oauth/token`, `/oauth/authorize`, and `/oauth/device`, especially if the legacy Password grant is enabled.
- **Use constant-time secret verification** (or salted password hashes like Argon2/bcrypt) inside custom `ClientRepository::validate_client` and `UserRepository::get_user_entity_by_credentials` implementations.
- **Avoid legacy grants:** Do not enable `PasswordGrant` or `ImplicitGrant` for new applications.

## Threat model and vulnerability reporting

See the [threat model](../design/threat-model.md) for the full threat analysis and fuzz targets. To report a security vulnerability privately, follow [SECURITY.md](../SECURITY.md).
