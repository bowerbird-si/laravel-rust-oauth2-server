# Threat model: `laravel-rust-oauth2-server`

This document defines the security boundaries, threats, and mitigations for `laravel-rust-oauth2-server-core` and `laravel-rust-oauth2-server`.

## 1. Scope and trust boundaries

- **Untrusted inputs:**
  - HTTP authorization endpoint query parameters (`response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method`).
  - HTTP token endpoint form bodies and `Authorization` headers (`grant_type`, `client_id`, `client_secret`, `code`, `redirect_uri`, `code_verifier`, `refresh_token`, `username`, `password`, `device_code`, `scope`).
  - Encrypted authorization code and refresh token ciphertexts (`defuse/php-encryption` v2 format).
  - Compact JWS Bearer access tokens presented to the resource server in `Authorization` headers.
  - Device authorization endpoint form parameters and polling requests.
- **Trusted assets:**
  - RSA private signing key (`PrivateKey`) and optional PEM passphrase.
  - Symmetric Defuse encryption key or encryption password (`EncryptionKey`).
  - Public verification key on the resource server.
  - Repository persistence state for clients, scopes, access tokens, authorization codes, refresh tokens, device codes, and users.

## 2. Threats and mitigations

### T1. Open redirect and redirect URI manipulation
- **Attack:** An attacker supplies a prefix-matched, subdomain-spoofed, path-traversed, userinfo-spoofed, or unregistered `redirect_uri` to steal authorization codes, access tokens, or redirect error responses to an attacker-controlled origin.
- **Mitigation:**
  - `RedirectUriValidator` performs exact byte-for-byte matching against the client's registered redirect URIs.
  - Loopback port flexibility applies strictly per RFC 8252 Section 7.3 (`http://127.0.0.1` and `http://[::1]` only; `https`, `localhost`, and all other hosts require exact matches).
  - Redirect URIs containing `#` fragments, control characters (`\r`, `\n`, NUL), or malformed URLs are rejected.
  - `validate_authorization_request` validates `client_id` and `redirect_uri` before any scope or PKCE check. Error responses NEVER redirect unless both the client and redirect URI have already been validated.
  - On the token endpoint, `redirect_uri` must match the exact `redirect_uri` recorded in the encrypted authorization code payload.

### T2. PKCE downgrade and verifier forgery (RFC 7636)
- **Attack:** An attacker intercepts an authorization code for a public client without PKCE, downgrades `S256` to `plain`, strips `code_challenge`, or probes `code_verifier` timing.
- **Mitigation:**
  - PKCE is required by default for all public clients (`require_code_challenge_for_public_clients = true`).
  - `S256` is enabled by default; `plain` is **disabled by default** and must be explicitly opted into via `allow_plain_pkce(true)` for legacy PHP compatibility.
  - Both `code_challenge` and `code_verifier` enforce RFC 7636 syntax (`^[A-Za-z0-9\-._~]{43,128}$`).
  - Sending `code_verifier` when the authorization code has no `code_challenge` is rejected with `invalid_request` to block PKCE downgrade attacks.
  - Both `S256` and `plain` comparisons use constant-time equality (`subtle::ConstantTimeEq`).

### T3. Authorization code replay and token theft (RFC 6749 Section 4.1.2)
- **Attack:** An attacker replays a previously used authorization code or races concurrent exchanges to mint duplicate access and refresh tokens.
- **Mitigation:**
  - Authorization codes are single-use and revoked via atomic consumption (`AuthCodeRepository::consume_auth_code`) during exchange.
  - Replays call `RefreshTokenRepository::close_family` before expiry checks and revoke all recorded access and refresh IDs.
  - Encrypted auth code payloads require `auth_code_id`, preventing encrypted refresh tokens from being replayed as authorization codes.

### T4. Refresh token replay, rotation bypass, and scope escalation
- **Attack:** An attacker reuses a rotated refresh token, presents a refresh token belonging to another client, or requests elevated scopes during refresh.
- **Mitigation:**
  - `revoke_refresh_tokens` defaults to `true`, revoking both the previous access token and the previous refresh token upon rotation.
  - Refresh tokens are bound to `client_id`; mismatch emits `refresh_token.client.failed` and returns `invalid_grant`.
  - Requested scopes on refresh must be a subset of the original grant's scopes; any added scope is rejected with `invalid_scope`.
  - Reuse returns `invalid_grant`. Family revocation is opt-in. See storage requirements below.

### T5. JWT algorithm confusion, `alg: none`, and weak keys
- **Attack:** An attacker presents an `alg: none` JWT, signs an `HS256` token using the server's RSA public key PEM, sends duplicate JSON keys (`{"sub":"attacker","sub":"victim"}`), uses a weak 1024-bit RSA key, or omits `exp`.
- **Mitigation:**
  - `BearerTokenValidator` pins the asymmetric algorithm (`RS256`) and strictly validates `header.alg == "RS256"`. `alg: none`, symmetric `HS*`, and all non-pinned algorithms are unconditionally rejected.
  - RSA keys enforce a minimum modulus of 2048 bits and a maximum of 8192 bits.
  - JWT header and payload JSON decoding rejects duplicate object keys at any nesting depth, enforces maximum token size (16 KiB) and JSON nesting depth (32), and requires unpadded canonical base64url.
  - `exp`, `nbf`, and `iat` are validated with checked `i64` arithmetic and bounded leeway (max 3600 seconds). Verified tokens require non-empty `jti`, `sub` and first audience. Only the `exp` requirement can be disabled for legacy tokens.

### T6. Ciphertext tampering, padding/MAC oracles, and KDF DoS
- **Attack:** An attacker modifies encrypted auth codes or refresh tokens, injects oversized hex strings to trigger memory exhaustion or slow PBKDF2 DoS, or exploits timing side channels during MAC verification.
- **Mitigation:**
  - Defuse v2 decryption enforces strict maximum ciphertext length (32 KiB of hex) and valid even-length hex before decoding or running PBKDF2/HKDF.
  - HMAC-SHA256 is verified in constant time over `version || salt || iv || ciphertext` before any decryption occurs (Encrypt-then-MAC).
  - Async grants offload password derivation to a blocking pool. Direct encryption and decryption APIs are synchronous. Only version header `0xDE 0xF5 0x02 0x00` is accepted (legacy v1 `aes-128-cbc` is rejected).

### T7. Client secret and credential timing side channels
- **Attack:** An attacker measures response times to brute-force confidential client secrets or Basic Auth credentials.
- **Mitigation:**
  - Built-in client credential verification compares secrets in constant time (`subtle::ConstantTimeEq`).
  - Public clients are rejected on `client_credentials` with `invalid_client`.
  - Confidential clients omitting `client_secret` are rejected before repository validation.

### T8. Unbounded token and code lifetimes
- **Attack:** Misconfiguration sets zero, negative, or multi-decade TTLs for auth codes, access tokens, refresh tokens, or device codes, causing integer overflow or non-expiring credentials.
- **Mitigation:**
  - All TTLs must be strictly positive (`>= 1 second`) and bounded by configurable upper limits (defaults: auth codes `<= 600s`, device codes `<= 1800s`, access tokens `<= 86400s`, refresh tokens `<= 31536000s`), validated with checked arithmetic.

### T9. Device code polling abuse (RFC 8628)
- **Attack:** A malicious client polls the token endpoint aggressively to brute-force device codes or exhaust server resources.
- **Mitigation:**
  - `DeviceCodeGrant` records `last_polled_at` before responding and returns `slow_down` whenever a pending code is polled before `last_polled_at + interval` (default 5 seconds, increasing by 5 on each early poll up to 300).
  - User codes use the unambiguous 20-character consonant alphabet `BCDFGHJKLMNPQRSTVWXZ` generated from OS CSPRNG (`getrandom`).
  - Device codes are bound to the requesting client, checked for expiry and revocation, and atomically consumed before token issuance.

### T10. Key material and secret leakage
- **Attack:** Private keys, passphrases, encryption keys, client secrets, or raw tokens appear in `Debug` output, error messages, logs, or heap memory after drop.
- **Mitigation:**
  - `PrivateKey`, `EncryptionKey`, `ClientSecret`, credentials, OAuth requests, code entities and responses use custom `Debug` formatting.
  - `ClientSecret`, `BasicAuthCredentials` and `EncryptionKey` zeroize on drop. Ordinary strings and serialized responses can retain sensitive data.
  - Keep user input, raw responses, redirects and custom error text out of logs.
  - All library crates enforce `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `#![deny(clippy::unwrap_used)]`, and `#![deny(clippy::expect_used)]`.

### T11. Legacy grants (`password` and `implicit`)
- **Attack:** Applications inadvertently expose OAuth 2.0 Password or Implicit grants, which are deprecated in OAuth 2.1 due to credential exposure and token leakage in URLs/fragments.
- **Mitigation:**
  - Neither `PasswordGrant` nor `ImplicitGrant` is enabled by default; callers must explicitly construct and enable them.
  - Both types and all documentation explicitly mark them as legacy and discouraged in favor of Authorization Code + PKCE (`S256`).

## 3. Fuzzing plan

Fuzz targets in `fuzz/` exercise several untrusted input parsers:
1. `fuzz_bearer_jwt`: arbitrary inputs fed to `BearerTokenValidator` / compact JWT parsing, strict duplicate-key JSON parsing, and RS256 verification.
2. `fuzz_defuse_decrypt`: arbitrary strings fed to Defuse v2 hex decoding, header validation, HMAC verification and key parsing.
3. `fuzz_redirect_uri`: arbitrary candidate URIs against fixed registrations fed to `RedirectUriValidator` (exact and RFC 8252 loopback matching).
4. `fuzz_http_params`: arbitrary HTTP `Authorization` Basic/Bearer headers and PKCE verifier syntax.

Committed seed corpora live under `fuzz/corpus/<target>/`.

## Storage and request limits

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `record_issued_tokens` and `close_family` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `revoke_family_on_reuse(true)` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `decide_device_code` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `poll_device_code` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.
