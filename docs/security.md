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
- Keys, secret wrappers, OAuth requests, responses and code entities redact sensitive fields in `Debug`. Never log raw fields, wire responses or redirect locations. Only dedicated secret buffers are zeroized.

## What your application must still do

- **Serve all OAuth endpoints over HTTPS** (TLS) so authorization codes, client secrets, refresh tokens, and Bearer JWTs cannot be intercepted in transit.
- **Use atomic persistence in custom repositories:** Implement `AuthCodeRepository::consume_auth_code`, `DeviceCodeRepository::consume_device_code` and `RefreshTokenRepository::consume_refresh_token` with atomic conditional database updates (or Redis Lua/CAS) in multi-worker deployments.
- **Protect the user consent form against CSRF and clickjacking** (`SameSite` session cookies, CSRF tokens, `X-Frame-Options` / `frame-ancestors`).
- **Apply HTTP rate limits** to `/oauth/token`, `/oauth/authorize`, and `/oauth/device`, especially if the legacy Password grant is enabled.
- **Use constant-time secret verification** (or salted password hashes like Argon2/bcrypt) inside custom `ClientRepository::validate_client` and `UserRepository::get_user_entity_by_credentials` implementations.
- **Avoid legacy grants:** Do not enable `PasswordGrant` or `ImplicitGrant` for new applications.

## Threat model and vulnerability reporting

See the [threat model](../design/threat-model.md) for the full threat analysis and fuzz targets. To report a security vulnerability privately, follow [SECURITY.md](../SECURITY.md).

## Shared storage

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `record_issued_tokens` and `close_family` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `revoke_family_on_reuse(true)` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `decide_device_code` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `poll_device_code` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.

## Distinguish machine and user access

Client credentials put the client ID in the subject, as in PHP. `is_client_token()` checks whether those IDs match. Keep client and user IDs in separate namespaces. If they can overlap, equality cannot establish the grant type. Check trusted issuance records before authorizing a user action.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.
