# Configuration

Configure RSA signing keys, Defuse v2 encryption keys, token lifetimes, PKCE toggles, and Bearer validation options through `OAuth2ServerConfig` or `OAUTH2_*` environment variables.

## Environment variables

`OAuth2ServerConfig::from_env(&env)` reads the following variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `OAUTH2_PRIVATE_KEY` | none | Inline RSA private key PEM (PKCS#8, encrypted PKCS#8, or PKCS#1) |
| `OAUTH2_PRIVATE_KEY_PATH` | none | Filesystem path (optional `file://` prefix) to the RSA private key PEM |
| `OAUTH2_PRIVATE_KEY_PASSPHRASE` | none | Passphrase for an encrypted PKCS#8 RSA private key |
| `OAUTH2_PUBLIC_KEY` | derived | Inline RSA public key PEM (SPKI or PKCS#1); derived from private key if omitted |
| `OAUTH2_PUBLIC_KEY_PATH` | derived | Filesystem path to the RSA public key PEM |
| `OAUTH2_CHECK_KEY_PERMISSIONS` | `true` | Enforce Unix file mode `0400/0440/0600/0640/0660` when loading keys from files |
| `OAUTH2_ENCRYPTION_KEY` | none | 256-bit `Defuse\Crypto\Key` ASCII-safe hex string (`def00000...`) |
| `OAUTH2_ENCRYPTION_PASSWORD` | none | Password for Defuse PBKDF2-HMAC-SHA256 encryption (used when `OAUTH2_ENCRYPTION_KEY` is unset) |
| `OAUTH2_DEFAULT_SCOPE` | `""` | Space-delimited default scopes applied when a request omits `scope` |
| `OAUTH2_ACCESS_TOKEN_TTL` | `3600` | Access token lifetime in seconds (bounded by `LifetimeBounds`) |
| `OAUTH2_AUTH_CODE_TTL` | `600` | Authorization code lifetime in seconds (max default `600`) |
| `OAUTH2_REFRESH_TOKEN_TTL` | `2592000` | Refresh token lifetime in seconds (30 days; max default `31536000`) |
| `OAUTH2_DEVICE_CODE_TTL` | `600` | Device code lifetime in seconds (max default `1800`) |
| `OAUTH2_DEVICE_RETRY_INTERVAL` | `5` | Minimum seconds between RFC 8628 polling attempts (`1..=300`) |
| `OAUTH2_DEVICE_VERIFICATION_URI` | `"/oauth/device"` | Verification URI returned by the device authorization endpoint |
| `OAUTH2_REVOKE_REFRESH_TOKENS` | `true` | Revoke the previous refresh token during rotation |
| `OAUTH2_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS` | `true` | Require `code_challenge` for public clients on Authorization Code requests |
| `OAUTH2_ALLOW_PLAIN_PKCE` | `false` | Permit RFC 7636 `plain` PKCE in addition to `S256` |
| `OAUTH2_JWT_LEEWAY` | `0` | Clock-skew leeway in seconds for Bearer validation (clamped to `3600`) |
| `OAUTH2_ALLOW_TOKENS_WITHOUT_EXP` | `false` | Accept legacy JWT access tokens lacking an `exp` claim |

## Key generation and file permissions

- RSA keys must have a modulus between 2048 and 8192 bits (`MIN_RSA_BITS..=MAX_RSA_BITS`). 1024-bit keys fail with `CryptoError::WeakOrOversizedRsaKey`.
- On Unix, `PrivateKey::from_file` and `PublicKey::from_file` check file mode bits when `check_permissions` is `true` and return `CryptoError::InsecurePermissions` if the key file is readable by other users.
- Generate a fresh Defuse v2 ASCII-safe encryption key in code with `DefuseKey::generate()?.to_ascii_safe_string()`. Prefer `OAUTH2_ENCRYPTION_KEY` over `OAUTH2_ENCRYPTION_PASSWORD` in production to avoid 100,000-iteration PBKDF2 overhead on every token exchange.

## Lifetime bounds

`LifetimeBounds` rejects zero or excessively long TTLs at configuration time:

| Credential | Default maximum |
| --- | --- |
| Authorization code | 600 seconds (10 minutes) |
| Device code | 1,800 seconds (30 minutes) |
| Access token | 86,400 seconds (24 hours) |
| Refresh token | 31,536,000 seconds (365 days) |

Override defaults via `AuthorizationServer::set_lifetime_bounds` only when your deployment explicitly requires different limits.
