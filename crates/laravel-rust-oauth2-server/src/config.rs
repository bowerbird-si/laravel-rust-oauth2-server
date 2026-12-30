//! Typed Laravel configuration for `laravel-rust-oauth2-server`.

use std::fmt;
use std::time::Duration;

use laravel::config::Env;
use laravel_rust_oauth2_server_core::{
    CryptoError, DEFAULT_ACCESS_TOKEN_TTL_SECS, DEFAULT_REFRESH_TOKEN_TTL_SECS, EncryptionKey,
    LifetimeBounds, MAX_LEEWAY_SECS, PrivateKey, PublicKey,
};
use zeroize::Zeroizing;

/// Typed Laravel configuration section for the OAuth 2.0 authorization and resource server.
///
/// Key material, passphrases, and encryption secrets are redacted in [`fmt::Debug`].
#[derive(Clone)]
#[non_exhaustive]
pub struct OAuth2ServerConfig {
    /// Inline RSA private key PEM (takes precedence over `private_key_path`).
    pub private_key_pem: Option<Zeroizing<String>>,
    /// Filesystem path to RSA private key PEM (`OAUTH2_PRIVATE_KEY_PATH`).
    pub private_key_path: Option<String>,
    /// Optional passphrase for an encrypted PKCS#8 RSA private key (`OAUTH2_PRIVATE_KEY_PASSPHRASE`).
    pub private_key_passphrase: Option<Zeroizing<String>>,
    /// Inline RSA public key PEM (optional; derived from private key if omitted).
    pub public_key_pem: Option<String>,
    /// Filesystem path to RSA public key PEM (`OAUTH2_PUBLIC_KEY_PATH`).
    pub public_key_path: Option<String>,
    /// Whether to enforce restrictive Unix file permissions (`0400/0440/0600/0640/0660`) on key files.
    pub check_key_permissions: bool,
    /// `Defuse\Crypto\Key` ASCII-safe hex encryption key (`OAUTH2_ENCRYPTION_KEY`).
    pub encryption_key: Option<Zeroizing<String>>,
    /// Password string for Defuse password-based encryption (`OAUTH2_ENCRYPTION_PASSWORD`).
    pub encryption_password: Option<Zeroizing<String>>,
    /// Default space-delimited scope string (`OAUTH2_DEFAULT_SCOPE`).
    pub default_scope: String,
    /// Default access token TTL in seconds (`OAUTH2_ACCESS_TOKEN_TTL`, default 3600).
    pub access_token_ttl_secs: u64,
    /// Authorization code TTL in seconds (`OAUTH2_AUTH_CODE_TTL`, default 600).
    pub auth_code_ttl_secs: u64,
    /// Refresh token TTL in seconds (`OAUTH2_REFRESH_TOKEN_TTL`, default 2592000).
    pub refresh_token_ttl_secs: u64,
    /// Device code TTL in seconds (`OAUTH2_DEVICE_CODE_TTL`, default 600).
    pub device_code_ttl_secs: u64,
    /// Device code polling interval in seconds (`OAUTH2_DEVICE_RETRY_INTERVAL`, default 5).
    pub device_retry_interval_secs: u64,
    /// Device authorization verification URI (`OAUTH2_DEVICE_VERIFICATION_URI`).
    pub device_verification_uri: Option<String>,
    /// Whether refresh token rotation revokes previous refresh tokens (default `true`).
    pub revoke_refresh_tokens: bool,
    /// Whether public clients must provide a PKCE code challenge (default `true`).
    pub require_pkce_for_public_clients: bool,
    /// Whether RFC 7636 `plain` PKCE is permitted in addition to `S256` (default `false`).
    pub allow_plain_pkce: bool,
    /// Clock skew leeway for Bearer JWT validation in seconds (default 0, max 3600).
    pub jwt_leeway_secs: u64,
    /// Opt-in flag to accept legacy JWTs without `exp` (default `false`).
    pub allow_tokens_without_exp: bool,
    /// Upper lifetime bounds enforced on all grants.
    pub lifetime_bounds: LifetimeBounds,
}

impl Default for OAuth2ServerConfig {
    fn default() -> Self {
        Self {
            private_key_pem: None,
            private_key_path: None,
            private_key_passphrase: None,
            public_key_pem: None,
            public_key_path: None,
            check_key_permissions: true,
            encryption_key: None,
            encryption_password: None,
            default_scope: String::new(),
            access_token_ttl_secs: DEFAULT_ACCESS_TOKEN_TTL_SECS,
            auth_code_ttl_secs: 600,
            refresh_token_ttl_secs: DEFAULT_REFRESH_TOKEN_TTL_SECS,
            device_code_ttl_secs: 600,
            device_retry_interval_secs: 5,
            device_verification_uri: None,
            revoke_refresh_tokens: true,
            require_pkce_for_public_clients: true,
            allow_plain_pkce: false,
            jwt_leeway_secs: 0,
            allow_tokens_without_exp: false,
            lifetime_bounds: LifetimeBounds::default(),
        }
    }
}

impl fmt::Debug for OAuth2ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2ServerConfig")
            .field("default_scope", &self.default_scope)
            .field("access_token_ttl_secs", &self.access_token_ttl_secs)
            .field("auth_code_ttl_secs", &self.auth_code_ttl_secs)
            .field("refresh_token_ttl_secs", &self.refresh_token_ttl_secs)
            .field("device_code_ttl_secs", &self.device_code_ttl_secs)
            .field("revoke_refresh_tokens", &self.revoke_refresh_tokens)
            .field(
                "require_pkce_for_public_clients",
                &self.require_pkce_for_public_clients,
            )
            .field("allow_plain_pkce", &self.allow_plain_pkce)
            .field("jwt_leeway_secs", &self.jwt_leeway_secs)
            .field("allow_tokens_without_exp", &self.allow_tokens_without_exp)
            .field("keys", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl OAuth2ServerConfig {
    /// Configuration section key (`"oauth2_server"`).
    pub const KEY: &'static str = "oauth2_server";

    /// Loads configuration from `OAUTH2_*` environment variables with secure defaults.
    pub fn from_env(env: &Env) -> Result<Self, CryptoError> {
        Ok(Self {
            private_key_pem: env.get::<String>("OAUTH2_PRIVATE_KEY").map(Zeroizing::new),
            private_key_path: env.get::<String>("OAUTH2_PRIVATE_KEY_PATH"),
            private_key_passphrase: env
                .get::<String>("OAUTH2_PRIVATE_KEY_PASSPHRASE")
                .map(Zeroizing::new),
            public_key_pem: env.get::<String>("OAUTH2_PUBLIC_KEY"),
            public_key_path: env.get::<String>("OAUTH2_PUBLIC_KEY_PATH"),
            check_key_permissions: parse_bool(env, "OAUTH2_CHECK_KEY_PERMISSIONS", true)?,
            encryption_key: env.get::<String>("OAUTH2_ENCRYPTION_KEY").map(Zeroizing::new),
            encryption_password: env
                .get::<String>("OAUTH2_ENCRYPTION_PASSWORD")
                .map(Zeroizing::new),
            default_scope: env.get::<String>("OAUTH2_DEFAULT_SCOPE").unwrap_or_default(),
            access_token_ttl_secs: parse_u64(env, "OAUTH2_ACCESS_TOKEN_TTL", DEFAULT_ACCESS_TOKEN_TTL_SECS)?,
            auth_code_ttl_secs: parse_u64(env, "OAUTH2_AUTH_CODE_TTL", 600)?,
            refresh_token_ttl_secs: parse_u64(
                env,
                "OAUTH2_REFRESH_TOKEN_TTL",
                DEFAULT_REFRESH_TOKEN_TTL_SECS,
            )?,
            device_code_ttl_secs: parse_u64(env, "OAUTH2_DEVICE_CODE_TTL", 600)?,
            device_retry_interval_secs: parse_u64(env, "OAUTH2_DEVICE_RETRY_INTERVAL", 5)?,
            device_verification_uri: env.get::<String>("OAUTH2_DEVICE_VERIFICATION_URI"),
            revoke_refresh_tokens: parse_bool(env, "OAUTH2_REVOKE_REFRESH_TOKENS", true)?,
            require_pkce_for_public_clients: parse_bool(env, "OAUTH2_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS", true)?,
            allow_plain_pkce: parse_bool(env, "OAUTH2_ALLOW_PLAIN_PKCE", false)?,
            jwt_leeway_secs: parse_u64(env, "OAUTH2_JWT_LEEWAY", 0)?.min(MAX_LEEWAY_SECS),
            allow_tokens_without_exp: parse_bool(env, "OAUTH2_ALLOW_TOKENS_WITHOUT_EXP", false)?,
            lifetime_bounds: LifetimeBounds::default(),
        })
    }

    /// Loads the configured RSA private key (inline PEM or file path).
    pub fn load_private_key(&self) -> Result<PrivateKey, CryptoError> {
        let pass = self.private_key_passphrase.as_deref().map(String::as_str);
        if let Some(ref pem) = self.private_key_pem {
            return PrivateKey::from_pem(pem, pass);
        }
        if let Some(ref path) = self.private_key_path {
            return PrivateKey::from_file(path, pass, self.check_key_permissions);
        }
        Err(CryptoError::InvalidKey)
    }

    /// Loads the configured RSA public key (inline PEM, file path, or derived from the private key).
    pub fn load_public_key(&self) -> Result<PublicKey, CryptoError> {
        if let Some(ref pem) = self.public_key_pem {
            return PublicKey::from_pem(pem);
        }
        if let Some(ref path) = self.public_key_path {
            return PublicKey::from_file(path, self.check_key_permissions);
        }
        self.load_private_key().map(|pk| pk.public_key())
    }

    /// Loads the configured Defuse v2 encryption key (`encryption_key` takes precedence over `encryption_password`).
    pub fn load_encryption_key(&self) -> Result<EncryptionKey, CryptoError> {
        if let Some(ref ascii) = self.encryption_key {
            return EncryptionKey::from_defuse_ascii(ascii);
        }
        if let Some(ref pw) = self.encryption_password {
            return EncryptionKey::from_password(pw.as_str());
        }
        Err(CryptoError::InvalidKey)
    }

    /// Returns the configured access token TTL as a [`Duration`].
    #[must_use]
    pub const fn access_token_ttl(&self) -> Duration {
        Duration::from_secs(self.access_token_ttl_secs)
    }

    /// Returns the configured auth code TTL as a [`Duration`].
    #[must_use]
    pub const fn auth_code_ttl(&self) -> Duration {
        Duration::from_secs(self.auth_code_ttl_secs)
    }

    /// Returns the configured refresh token TTL as a [`Duration`].
    #[must_use]
    pub const fn refresh_token_ttl(&self) -> Duration {
        Duration::from_secs(self.refresh_token_ttl_secs)
    }

    /// Returns the configured device code TTL as a [`Duration`].
    #[must_use]
    pub const fn device_code_ttl(&self) -> Duration {
        Duration::from_secs(self.device_code_ttl_secs)
    }
}

fn parse_bool(env: &Env, key: &'static str, default: bool) -> Result<bool, CryptoError> {
    let Some(raw) = env.get::<String>(key) else {
        return Ok(default);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "(true)" | "1" | "yes" | "on" => Ok(true),
        "false" | "(false)" | "0" | "no" | "off" => Ok(false),
        _ => Err(CryptoError::InvalidSetting(key)),
    }
}

fn parse_u64(env: &Env, key: &'static str, default: u64) -> Result<u64, CryptoError> {
    let Some(raw) = env.get::<String>(key) else {
        return Ok(default);
    };
    raw.trim()
        .parse::<u64>()
        .map_err(|_| CryptoError::InvalidSetting(key))
}
