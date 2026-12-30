//! Laravel for Rust service provider registering [`AuthorizationServer`] and [`ResourceServer`].

use std::sync::Arc;
use std::time::Duration;

use laravel::{
    config::{Config, Env},
    container::{Container, Registrar},
    foundation::ServiceProvider,
};
use laravel_rust_oauth2_server_core::{
    AccessTokenRepository, AuthCodeGrant, AuthCodeRepository, AuthorizationServer, BearerTokenValidator,
    ClientCredentialsGrant, ClientRepository, Clock, DeviceCodeGrant, DeviceCodeRepository,
    ExtraParamsProvider, ImplicitGrant, PasswordGrant, RefreshTokenGrant, RefreshTokenRepository,
    ResourceServer, ScopeRepository, SystemClock, UserRepository,
};

use crate::config::OAuth2ServerConfig;

/// Service provider that wires `AuthorizationServer` and `ResourceServer` into a Laravel for Rust container.
///
/// Repository traits are injected explicitly with no ORM coupling.
#[non_exhaustive]
pub struct OAuth2ServerServiceProvider {
    config: Option<OAuth2ServerConfig>,
    clients: Option<Arc<dyn ClientRepository>>,
    access_tokens: Arc<dyn AccessTokenRepository>,
    scopes: Option<Arc<dyn ScopeRepository>>,
    auth_codes: Option<Arc<dyn AuthCodeRepository>>,
    refresh_tokens: Option<Arc<dyn RefreshTokenRepository>>,
    users: Option<Arc<dyn UserRepository>>,
    device_codes: Option<Arc<dyn DeviceCodeRepository>>,
    enable_client_credentials: bool,
    enable_implicit_legacy: bool,
    implicit_query_delimiter: char,
    device_include_interval: bool,
    device_include_verification_uri_complete: bool,
    clock: Arc<dyn Clock>,
    extra_params: Option<Arc<dyn ExtraParamsProvider>>,
}

impl OAuth2ServerServiceProvider {
    /// Creates a service provider with the three mandatory repositories (`ClientRepository`,
    /// `AccessTokenRepository`, `ScopeRepository`).
    #[must_use]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        access_tokens: Arc<dyn AccessTokenRepository>,
        scopes: Arc<dyn ScopeRepository>,
    ) -> Self {
        Self {
            clients: Some(clients),
            scopes: Some(scopes),
            enable_client_credentials: true,
            ..Self::verification_only(access_tokens)
        }
    }

    /// Registers only a resource server. Supply the issuer's public key in the configuration.
    #[must_use]
    pub fn verification_only(access_tokens: Arc<dyn AccessTokenRepository>) -> Self {
        Self {
            config: None,
            clients: None,
            access_tokens,
            scopes: None,
            auth_codes: None,
            refresh_tokens: None,
            users: None,
            device_codes: None,
            enable_client_credentials: false,
            enable_implicit_legacy: false,
            implicit_query_delimiter: '#',
            device_include_interval: false,
            device_include_verification_uri_complete: false,
            clock: Arc::new(SystemClock),
            extra_params: None,
        }
    }

    /// Overrides the [`OAuth2ServerConfig`] instead of loading from environment variables.
    #[must_use]
    pub fn with_config(mut self, config: OAuth2ServerConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Enables the Authorization Code + PKCE grant using `auth_codes` and `refresh_tokens`.
    #[must_use]
    pub fn with_auth_code_grant(
        mut self,
        auth_codes: Arc<dyn AuthCodeRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
    ) -> Self {
        self.auth_codes = Some(auth_codes);
        self.refresh_tokens = Some(refresh_tokens);
        self
    }

    /// Enables the Refresh Token grant using `refresh_tokens`.
    #[must_use]
    pub fn with_refresh_token_grant(mut self, refresh_tokens: Arc<dyn RefreshTokenRepository>) -> Self {
        self.refresh_tokens = Some(refresh_tokens);
        self
    }

    /// Enables or disables the Client Credentials grant (enabled by default).
    #[must_use]
    pub const fn with_client_credentials_grant(mut self, enabled: bool) -> Self {
        self.enable_client_credentials = enabled;
        self
    }

    /// Enables the RFC 8628 Device Code grant using `device_codes` and `refresh_tokens`.
    #[must_use]
    pub fn with_device_code_grant(
        mut self,
        device_codes: Arc<dyn DeviceCodeRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
    ) -> Self {
        self.device_codes = Some(device_codes);
        self.refresh_tokens = Some(refresh_tokens);
        self
    }

    /// Configures optional `interval` and `verification_uri_complete` fields for RFC 8628 device responses.
    #[must_use]
    pub const fn with_device_code_options(
        mut self,
        include_interval: bool,
        include_verification_uri_complete: bool,
    ) -> Self {
        self.device_include_interval = include_interval;
        self.device_include_verification_uri_complete = include_verification_uri_complete;
        self
    }

    /// Opts into the legacy Password grant (**discouraged** per OAuth 2.1).
    #[must_use]
    pub fn with_legacy_password_grant(
        mut self,
        users: Arc<dyn UserRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
    ) -> Self {
        self.users = Some(users);
        self.refresh_tokens = Some(refresh_tokens);
        self
    }

    /// Opts into the legacy Implicit grant (**discouraged** per OAuth 2.1).
    #[must_use]
    pub const fn with_legacy_implicit_grant(mut self, query_delimiter: char) -> Self {
        self.enable_implicit_legacy = true;
        self.implicit_query_delimiter = query_delimiter;
        self
    }

    /// Injects a deterministic wall clock for testing.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Attaches an [`ExtraParamsProvider`] hook to Bearer token responses.
    #[must_use]
    pub fn with_extra_params(mut self, provider: Arc<dyn ExtraParamsProvider>) -> Self {
        self.extra_params = Some(provider);
        self
    }
    fn has_grants(&self) -> bool {
        // Code, device and password grants also enable refresh.
        self.enable_client_credentials || self.enable_implicit_legacy || self.refresh_tokens.is_some()
    }

    fn register_authorization_server(&self, app: &mut Registrar) {
        let clients = self.clients.clone();
        let access_tokens = self.access_tokens.clone();
        let scopes = self.scopes.clone();
        let auth_codes = self.auth_codes.clone();
        let refresh_tokens = self.refresh_tokens.clone();
        let users = self.users.clone();
        let device_codes = self.device_codes.clone();
        let enable_cc = self.enable_client_credentials;
        let enable_implicit = self.enable_implicit_legacy;
        let implicit_delim = self.implicit_query_delimiter;
        let device_interval = self.device_include_interval;
        let device_uri_complete = self.device_include_verification_uri_complete;
        let clock = self.clock.clone();
        let extra_params = self.extra_params.clone();

        app.singleton::<AuthorizationServer, _, _>(move |container| {
            let clients = clients.clone();
            let access_tokens = access_tokens.clone();
            let scopes = scopes.clone();
            let auth_codes = auth_codes.clone();
            let refresh_tokens = refresh_tokens.clone();
            let users = users.clone();
            let device_codes = device_codes.clone();
            let clock = clock.clone();
            let extra_params = extra_params.clone();

            async move {
                let cfg = container
                    .config()
                    .get::<OAuth2ServerConfig>()
                    .ok_or_else(|| framework_err("missing OAuth2ServerConfig"))?;

                let (Some(clients), Some(scopes)) = (clients, scopes) else {
                    return Err(framework_err(
                        "OAuth2 grants require client and scope repositories",
                    ));
                };
                let private_key = cfg
                    .load_private_key()
                    .map_err(|e| framework_err(format!("invalid OAuth2 private key: {e}")))?;
                let encryption_key = cfg
                    .load_encryption_key()
                    .map_err(|e| framework_err(format!("invalid OAuth2 encryption key: {e}")))?;

                let mut server =
                    AuthorizationServer::new(clients, access_tokens, scopes, private_key, encryption_key);
                server.set_default_scope(cfg.default_scope.clone());
                server.set_revoke_refresh_tokens(cfg.revoke_refresh_tokens);
                server.set_lifetime_bounds(cfg.lifetime_bounds);
                server.set_clock(clock);
                if let Some(provider) = extra_params {
                    server.set_extra_params_provider(provider);
                }

                let at_ttl = Some(cfg.access_token_ttl());

                if let (Some(ac_repo), Some(rt_repo)) = (auth_codes, refresh_tokens.clone()) {
                    let mut grant = AuthCodeGrant::new(ac_repo, rt_repo, cfg.auth_code_ttl())
                        .map_err(|e| framework_err(e.to_string()))?
                        .with_refresh_token_ttl(cfg.refresh_token_ttl())
                        .map_err(|e| framework_err(e.to_string()))?
                        .allow_plain_pkce(cfg.allow_plain_pkce);
                    if !cfg.require_pkce_for_public_clients {
                        grant = grant.disable_require_code_challenge_for_public_clients();
                    }
                    server
                        .enable_grant_type(grant, at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                if enable_cc {
                    server
                        .enable_grant_type(ClientCredentialsGrant::new(), at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                if let Some(rt_repo) = refresh_tokens.clone() {
                    let grant = RefreshTokenGrant::new(rt_repo)
                        .with_refresh_token_ttl(cfg.refresh_token_ttl())
                        .map_err(|e| framework_err(e.to_string()))?;
                    server
                        .enable_grant_type(grant, at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                if let (Some(u_repo), Some(rt_repo)) = (users, refresh_tokens.clone()) {
                    let grant = PasswordGrant::new(u_repo, rt_repo)
                        .with_refresh_token_ttl(cfg.refresh_token_ttl())
                        .map_err(|e| framework_err(e.to_string()))?;
                    server
                        .enable_grant_type(grant, at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                if enable_implicit {
                    let grant = ImplicitGrant::new(cfg.access_token_ttl())
                        .map_err(|e| framework_err(e.to_string()))?
                        .with_query_delimiter(implicit_delim);
                    server
                        .enable_grant_type(grant, at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                if let (Some(dc_repo), Some(rt_repo)) = (device_codes, refresh_tokens) {
                    let uri = cfg
                        .device_verification_uri
                        .clone()
                        .unwrap_or_else(|| "/oauth/device".to_owned());
                    let grant = DeviceCodeGrant::new(
                        dc_repo,
                        rt_repo,
                        cfg.device_code_ttl(),
                        uri,
                        cfg.device_retry_interval_secs,
                    )
                    .map_err(|e| framework_err(e.to_string()))?
                    .with_refresh_token_ttl(cfg.refresh_token_ttl())
                    .map_err(|e| framework_err(e.to_string()))?
                    .with_interval_visibility(device_interval)
                    .with_include_verification_uri_complete(device_uri_complete);
                    server
                        .enable_grant_type(grant, at_ttl)
                        .map_err(|e| framework_err(e.to_string()))?;
                }

                Ok(server)
            }
        });
    }
}

fn framework_err(msg: impl Into<String>) -> laravel::Error {
    laravel::Error::msg(msg.into())
}

#[derive(Clone)]
struct ConfigFailure(String);
impl ServiceProvider for OAuth2ServerServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let resolved = self
            .config
            .clone()
            .map_or_else(|| OAuth2ServerConfig::from_env(env), Ok);
        match resolved {
            Ok(cfg) => {
                config.set(cfg);
            }
            Err(e) => {
                config.set(ConfigFailure(e.to_string()));
            }
        }
    }

    fn register(&self, app: &mut Registrar) {
        if self.has_grants() {
            self.register_authorization_server(app);
        }

        let access_tokens_rs = self.access_tokens.clone();
        let clock_rs = self.clock.clone();
        app.singleton::<ResourceServer, _, _>(move |container| {
            let access_tokens = access_tokens_rs.clone();
            let clock = clock_rs.clone();
            async move {
                let cfg = container
                    .config()
                    .get::<OAuth2ServerConfig>()
                    .ok_or_else(|| framework_err("missing OAuth2ServerConfig"))?;
                let public_key = cfg
                    .load_public_key()
                    .map_err(|e| framework_err(format!("invalid OAuth2 public key: {e}")))?;

                let validator = BearerTokenValidator::new(access_tokens, public_key)
                    .with_leeway(Duration::from_secs(cfg.jwt_leeway_secs))
                    .allow_tokens_without_exp(cfg.allow_tokens_without_exp)
                    .with_clock(clock);

                Ok(ResourceServer::with_validator(Arc::new(validator)))
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        // Validate configuration eagerly at boot so misconfigured keys fail fast.
        if let Some(error) = app.config().get::<ConfigFailure>() {
            return Err(framework_err(error.0.clone()));
        }
        if self.has_grants() {
            app.resolve::<AuthorizationServer>().await?;
        }
        app.resolve::<ResourceServer>().await?;
        Ok(())
    }
}
