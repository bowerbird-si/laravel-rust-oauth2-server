//! Framework-free, ORM-agnostic repository traits matching PHP's `Repositories\*Interface`,
//! plus thread-safe in-memory implementations for testing and embedded use.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;

use subtle::ConstantTimeEq;

use crate::entities::{AccessToken, AuthCode, Client, ClientSecret, DeviceCode, RefreshToken, Scope, User};
use crate::error::RepositoryError;

/// Boxed future type alias enabling dyn-compatible async repository traits without macro dependencies.
pub type RepoFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pair of `(access_token_id, Option<refresh_token_id>)` recorded for auth code replay revocation.
pub type IssuedTokenPair = (String, Option<String>);

/// Client persistence trait corresponding to PHP's `ClientRepositoryInterface`.
pub trait ClientRepository: Send + Sync {
    /// Looks up a client entity by `client_id`.
    fn get_client_entity<'a>(
        &'a self,
        client_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<Client>, RepositoryError>>;

    /// Validates a confidential client's secret (implementations MUST use constant-time comparison).
    fn validate_client<'a>(
        &'a self,
        client_id: &'a str,
        client_secret: Option<&'a str>,
        grant_type: Option<&'a str>,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
}

/// Scope persistence trait corresponding to PHP's `ScopeRepositoryInterface`.
pub trait ScopeRepository: Send + Sync {
    /// Looks up a valid scope entity by identifier.
    fn get_scope_entity_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> RepoFuture<'a, Result<Option<Scope>, RepositoryError>>;

    /// Finalizes requested scopes for the given grant, client, optional user, and optional auth code ID.
    fn finalize_scopes<'a>(
        &'a self,
        scopes: Vec<Scope>,
        grant_type: &'a str,
        client: &'a Client,
        user_id: Option<&'a str>,
        auth_code_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<Scope>, RepositoryError>>;
}

/// Access token persistence trait corresponding to PHP's `AccessTokenRepositoryInterface`.
pub trait AccessTokenRepository: Send + Sync {
    /// Persists a newly issued access token. Return [`RepositoryError::UniqueConstraintViolation`] on duplicate ID.
    fn persist_new_access_token<'a>(
        &'a self,
        token: &'a AccessToken,
    ) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Revokes an access token by its `jti` identifier.
    fn revoke_access_token<'a>(&'a self, token_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Reports whether the access token with `token_id` has been revoked.
    fn is_access_token_revoked<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
}

/// Authorization code persistence trait corresponding to PHP's `AuthCodeRepositoryInterface`,
/// extended with atomic single-use consumption and replay token tracking (RFC 6749 Section 4.1.2).
pub trait AuthCodeRepository: Send + Sync {
    /// Persists a newly issued authorization code.
    fn persist_new_auth_code<'a>(
        &'a self,
        auth_code: &'a AuthCode,
    ) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Revokes an authorization code by identifier.
    fn revoke_auth_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Reports whether the authorization code has been revoked or already consumed.
    fn is_auth_code_revoked<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>>;

    /// Atomically marks `code_id` as consumed/revoked if it has not yet been revoked.
    ///
    /// Returns `Ok(true)` if this call consumed the code for the first time, or `Ok(false)` if
    /// the code was already revoked (indicating replay).
    fn consume_auth_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>>;
}

/// Refresh token persistence trait corresponding to PHP's `RefreshTokenRepositoryInterface`.
pub trait RefreshTokenRepository: Send + Sync {
    /// Atomically close the family before returning its members. Keep the marker even for empty families.
    fn close_family<'a>(
        &'a self,
        family: &'a str,
    ) -> RepoFuture<'a, Result<Vec<IssuedTokenPair>, RepositoryError>>;
    /// Atomically append the pair unless closed. Return false for a closed family.
    fn record_issued_tokens<'a>(
        &'a self,
        family: &'a str,
        pair: IssuedTokenPair,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
    /// Look up a refresh token family, falling back to the original token ID for imported tokens.
    fn token_family<'a>(&'a self, token: &'a str) -> RepoFuture<'a, Result<String, RepositoryError>>;
    /// Persists a newly issued refresh token.
    fn persist_new_refresh_token<'a>(
        &'a self,
        refresh_token: &'a RefreshToken,
    ) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Revokes a refresh token by identifier.
    fn revoke_refresh_token<'a>(&'a self, token_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Reports whether a refresh token has been revoked.
    fn is_refresh_token_revoked<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;

    /// Reports whether this repository issues refresh tokens (matches PHP returning `null` from `getNewRefreshToken()`).
    fn issues_refresh_tokens(&self) -> bool {
        true
    }

    /// Atomically marks `token_id` as revoked if not already revoked (returns `Ok(true)` if freshly revoked, `Ok(false)` on replay).
    fn consume_refresh_token<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
}

/// User credential validation trait corresponding to PHP's `UserRepositoryInterface`.
pub trait UserRepository: Send + Sync {
    /// Validates resource owner credentials for the legacy Password grant.
    fn get_user_entity_by_credentials<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
        grant_type: &'a str,
        client: &'a Client,
    ) -> RepoFuture<'a, Result<Option<User>, RepositoryError>>;
}

/// Device code persistence trait corresponding to PHP's `DeviceCodeRepositoryInterface`.
pub trait DeviceCodeRepository: Send + Sync {
    /// Atomically update only pending poll time and interval. Compare whole seconds and return whether the poll was early.
    fn poll_device_code<'a>(
        &'a self,
        id: &'a str,
        now: i64,
        minimum: u64,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
    /// Atomically decide a pending, unexpired, unrevoked code. Return true only on transition.
    fn decide_device_code<'a>(
        &'a self,
        id: &'a str,
        user: &'a str,
        approved: bool,
        now: i64,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
    /// Atomically revoke an unused code. Return true only to the first caller.
    fn consume_device_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>>;

    /// Persists or updates a device code entity.
    fn persist_device_code<'a>(
        &'a self,
        device_code: &'a DeviceCode,
    ) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Looks up a device code entity by its `device_code` identifier.
    fn get_device_code_entity<'a>(
        &'a self,
        device_code: &'a str,
    ) -> RepoFuture<'a, Result<Option<DeviceCode>, RepositoryError>>;

    /// Revokes a device code by identifier.
    fn revoke_device_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>>;

    /// Reports whether a device code has been revoked.
    fn is_device_code_revoked<'a>(
        &'a self,
        code_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>>;
}

// ---------------------------------------------------------------------------
// Thread-safe in-memory implementations for testing and embedded servers
// ---------------------------------------------------------------------------

/// Thread-safe in-memory [`ClientRepository`] using constant-time secret comparison.
#[derive(Debug, Default)]
pub struct InMemoryClientRepository {
    clients: RwLock<HashMap<String, (Client, Option<ClientSecret>)>>,
}

impl InMemoryClientRepository {
    /// Creates an empty in-memory client repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a client with an optional confidential secret.
    pub fn insert(&self, client: Client, secret: Option<ClientSecret>) {
        if let Ok(mut guard) = self.clients.write() {
            guard.insert(client.id.clone(), (client, secret));
        }
    }
}

impl ClientRepository for InMemoryClientRepository {
    fn get_client_entity<'a>(
        &'a self,
        client_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<Client>, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .clients
                .read()
                .map_err(|_| RepositoryError::Storage("client repository lock poisoned".to_owned()))?;
            Ok(guard.get(client_id).map(|(c, _)| c.clone()))
        })
    }

    fn validate_client<'a>(
        &'a self,
        client_id: &'a str,
        client_secret: Option<&'a str>,
        _grant_type: Option<&'a str>,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .clients
                .read()
                .map_err(|_| RepositoryError::Storage("client repository lock poisoned".to_owned()))?;
            let Some((client, stored_secret)) = guard.get(client_id) else {
                return Ok(false);
            };
            if !client.is_confidential {
                return Ok(true);
            }
            match (stored_secret, client_secret) {
                (Some(expected), Some(provided)) => {
                    Ok(bool::from(expected.as_bytes().ct_eq(provided.as_bytes())))
                }
                _ => Ok(false),
            }
        })
    }
}

/// Thread-safe in-memory [`ScopeRepository`].
#[derive(Debug, Default)]
pub struct InMemoryScopeRepository {
    scopes: RwLock<HashSet<String>>,
}

impl InMemoryScopeRepository {
    /// Creates a repository containing the given scope identifiers.
    #[must_use]
    pub fn from_identifiers<I, S>(identifiers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: RwLock::new(identifiers.into_iter().map(Into::into).collect()),
        }
    }

    /// Inserts a valid scope identifier.
    pub fn insert(&self, identifier: impl Into<String>) {
        if let Ok(mut guard) = self.scopes.write() {
            guard.insert(identifier.into());
        }
    }
}

impl ScopeRepository for InMemoryScopeRepository {
    fn get_scope_entity_by_identifier<'a>(
        &'a self,
        identifier: &'a str,
    ) -> RepoFuture<'a, Result<Option<Scope>, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .scopes
                .read()
                .map_err(|_| RepositoryError::Storage("scope repository lock poisoned".to_owned()))?;
            if guard.contains(identifier) {
                Ok(Some(Scope::new(identifier)))
            } else {
                Ok(None)
            }
        })
    }

    fn finalize_scopes<'a>(
        &'a self,
        scopes: Vec<Scope>,
        _grant_type: &'a str,
        _client: &'a Client,
        _user_id: Option<&'a str>,
        _auth_code_id: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<Scope>, RepositoryError>> {
        Box::pin(async move { Ok(scopes) })
    }
}

/// Thread-safe in-memory [`AccessTokenRepository`].
#[derive(Debug, Default)]
pub struct InMemoryAccessTokenRepository {
    tokens: RwLock<HashMap<String, AccessToken>>,
    revoked: RwLock<HashSet<String>>,
}

impl InMemoryAccessTokenRepository {
    /// Creates an empty in-memory access token repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all revoked access token IDs.
    #[must_use]
    pub fn revoked_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .revoked
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }
}

impl AccessTokenRepository for InMemoryAccessTokenRepository {
    fn persist_new_access_token<'a>(
        &'a self,
        token: &'a AccessToken,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .tokens
                .write()
                .map_err(|_| RepositoryError::Storage("access token repository lock poisoned".to_owned()))?;
            if guard.contains_key(&token.id) {
                return Err(RepositoryError::UniqueConstraintViolation);
            }
            guard.insert(token.id.clone(), token.clone());
            Ok(())
        })
    }

    fn revoke_access_token<'a>(&'a self, token_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("access token repository lock poisoned".to_owned()))?;
            guard.insert(token_id.to_owned());
            Ok(())
        })
    }

    fn is_access_token_revoked<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .revoked
                .read()
                .map_err(|_| RepositoryError::Storage("access token repository lock poisoned".to_owned()))?;
            Ok(guard.contains(token_id))
        })
    }
}

/// Thread-safe in-memory [`AuthCodeRepository`] with atomic single-use consumption and replay tracking.
#[derive(Debug, Default)]
pub struct InMemoryAuthCodeRepository {
    codes: RwLock<HashMap<String, AuthCode>>,
    revoked: RwLock<HashSet<String>>,
}

impl InMemoryAuthCodeRepository {
    /// Creates an empty in-memory authorization code repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a sorted snapshot of all revoked auth code IDs.
    #[must_use]
    pub fn revoked_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .revoked
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }
}

impl AuthCodeRepository for InMemoryAuthCodeRepository {
    fn persist_new_auth_code<'a>(
        &'a self,
        auth_code: &'a AuthCode,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .codes
                .write()
                .map_err(|_| RepositoryError::Storage("auth code repository lock poisoned".to_owned()))?;
            if guard.contains_key(&auth_code.id) {
                return Err(RepositoryError::UniqueConstraintViolation);
            }
            guard.insert(auth_code.id.clone(), auth_code.clone());
            Ok(())
        })
    }

    fn revoke_auth_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("auth code repository lock poisoned".to_owned()))?;
            guard.insert(code_id.to_owned());
            Ok(())
        })
    }

    fn is_auth_code_revoked<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .revoked
                .read()
                .map_err(|_| RepositoryError::Storage("auth code repository lock poisoned".to_owned()))?;
            Ok(guard.contains(code_id))
        })
    }

    fn consume_auth_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("auth code repository lock poisoned".to_owned()))?;
            Ok(guard.insert(code_id.to_owned()))
        })
    }
}

/// Thread-safe in-memory [`RefreshTokenRepository`] with atomic single-use rotation.
#[derive(Debug, Default)]
pub struct InMemoryRefreshTokenRepository {
    families: RwLock<Families>,
    tokens: RwLock<HashMap<String, RefreshToken>>,
    revoked: RwLock<HashSet<String>>,
    enabled: bool,
}

impl InMemoryRefreshTokenRepository {
    /// Creates an enabled in-memory refresh token repository.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tokens: RwLock::new(HashMap::new()),
            revoked: RwLock::new(HashSet::new()),
            families: Default::default(),
            enabled: true,
        }
    }

    /// Creates a repository that declines to issue refresh tokens (matching PHP `getNewRefreshToken(): null`).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            tokens: RwLock::new(HashMap::new()),
            revoked: RwLock::new(HashSet::new()),
            families: Default::default(),
            enabled: false,
        }
    }

    /// Returns a sorted snapshot of all revoked refresh token IDs.
    #[must_use]
    pub fn revoked_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .revoked
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }
}

impl RefreshTokenRepository for InMemoryRefreshTokenRepository {
    fn close_family<'a>(
        &'a self,
        family: &'a str,
    ) -> RepoFuture<'a, Result<Vec<IssuedTokenPair>, RepositoryError>> {
        Box::pin(async move {
            let mut state = self
                .families
                .write()
                .map_err(|_| RepositoryError::Storage("token families".into()))?;
            state.closed.insert(family.into());
            Ok(state.pairs.get(family).cloned().unwrap_or_default())
        })
    }
    fn record_issued_tokens<'a>(
        &'a self,
        family: &'a str,
        pair: IssuedTokenPair,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut state = self
                .families
                .write()
                .map_err(|_| RepositoryError::Storage("token families".into()))?;
            if state.closed.contains(family) {
                return Ok(false);
            }
            if let Some(token) = &pair.1 {
                state.roots.insert(token.clone(), family.into());
            }
            state.pairs.entry(family.into()).or_default().push(pair);
            Ok(true)
        })
    }
    fn token_family<'a>(&'a self, token: &'a str) -> RepoFuture<'a, Result<String, RepositoryError>> {
        Box::pin(async move {
            let state = self
                .families
                .read()
                .map_err(|_| RepositoryError::Storage("token families".into()))?;
            Ok(state
                .roots
                .get(token)
                .cloned()
                .unwrap_or_else(|| format!("refresh:{token}")))
        })
    }
    fn persist_new_refresh_token<'a>(
        &'a self,
        refresh_token: &'a RefreshToken,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .tokens
                .write()
                .map_err(|_| RepositoryError::Storage("refresh token repository lock poisoned".to_owned()))?;
            if guard.contains_key(&refresh_token.id) {
                return Err(RepositoryError::UniqueConstraintViolation);
            }
            guard.insert(refresh_token.id.clone(), refresh_token.clone());
            Ok(())
        })
    }

    fn revoke_refresh_token<'a>(&'a self, token_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("refresh token repository lock poisoned".to_owned()))?;
            guard.insert(token_id.to_owned());
            Ok(())
        })
    }

    fn is_refresh_token_revoked<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .revoked
                .read()
                .map_err(|_| RepositoryError::Storage("refresh token repository lock poisoned".to_owned()))?;
            Ok(guard.contains(token_id))
        })
    }

    fn issues_refresh_tokens(&self) -> bool {
        self.enabled
    }

    fn consume_refresh_token<'a>(
        &'a self,
        token_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("refresh token repository lock poisoned".to_owned()))?;
            Ok(guard.insert(token_id.to_owned()))
        })
    }
}

/// Thread-safe in-memory [`UserRepository`] using constant-time password comparison (for testing only).
#[derive(Debug, Default)]
pub struct InMemoryUserRepository {
    users: RwLock<HashMap<String, (User, ClientSecret)>>,
}

impl InMemoryUserRepository {
    /// Creates an empty in-memory user repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a synthetic test user with username, password, and user ID.
    pub fn insert(&self, username: impl Into<String>, password: impl Into<String>, user: User) {
        if let Ok(mut guard) = self.users.write() {
            guard.insert(username.into(), (user, ClientSecret::new(password)));
        }
    }
}

impl UserRepository for InMemoryUserRepository {
    fn get_user_entity_by_credentials<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
        _grant_type: &'a str,
        _client: &'a Client,
    ) -> RepoFuture<'a, Result<Option<User>, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .users
                .read()
                .map_err(|_| RepositoryError::Storage("user repository lock poisoned".to_owned()))?;
            let Some((user, stored_pw)) = guard.get(username) else {
                return Ok(None);
            };
            if bool::from(stored_pw.as_bytes().ct_eq(password.as_bytes())) {
                Ok(Some(user.clone()))
            } else {
                Ok(None)
            }
        })
    }
}

/// Thread-safe in-memory [`DeviceCodeRepository`].
#[derive(Debug, Default)]
pub struct InMemoryDeviceCodeRepository {
    codes: RwLock<HashMap<String, DeviceCode>>,
    revoked: RwLock<HashSet<String>>,
}

impl InMemoryDeviceCodeRepository {
    /// Creates an empty in-memory device code repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl DeviceCodeRepository for InMemoryDeviceCodeRepository {
    fn poll_device_code<'a>(
        &'a self,
        id: &'a str,
        now: i64,
        minimum: u64,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut codes = self
                .codes
                .write()
                .map_err(|_| RepositoryError::Storage("device repository".into()))?;
            let Some(code) = codes.get_mut(id) else {
                return Ok(false);
            };
            if code.user_id.is_some() {
                return Ok(false);
            }
            let interval = code.interval.max(minimum).min(300);
            let early = code
                .last_polled_at
                .is_some_and(|last| last.saturating_add(interval as i64) > now);
            code.last_polled_at = Some(now);
            if early {
                code.interval = (interval + 5).min(300);
            }
            Ok(early)
        })
    }
    fn decide_device_code<'a>(
        &'a self,
        id: &'a str,
        user: &'a str,
        approved: bool,
        now: i64,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut codes = self
                .codes
                .write()
                .map_err(|_| RepositoryError::Storage("device repository".into()))?;
            let Some(code) = codes.get_mut(id) else {
                return Ok(false);
            };
            if code.user_id.is_some() {
                return Ok(false);
            }
            if user.is_empty()
                || now > code.expires_at
                || self
                    .revoked
                    .read()
                    .map_err(|_| RepositoryError::Storage("device repository".into()))?
                    .contains(id)
            {
                return Ok(false);
            }
            code.user_id = Some(user.to_owned());
            code.user_approved = approved;
            Ok(true)
        })
    }
    fn consume_device_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("device code repository lock poisoned".to_owned()))?;
            Ok(guard.insert(code_id.to_owned()))
        })
    }

    fn persist_device_code<'a>(
        &'a self,
        device_code: &'a DeviceCode,
    ) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .codes
                .write()
                .map_err(|_| RepositoryError::Storage("device code repository lock poisoned".to_owned()))?;
            guard.insert(device_code.id.clone(), device_code.clone());
            Ok(())
        })
    }

    fn get_device_code_entity<'a>(
        &'a self,
        device_code: &'a str,
    ) -> RepoFuture<'a, Result<Option<DeviceCode>, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .codes
                .read()
                .map_err(|_| RepositoryError::Storage("device code repository lock poisoned".to_owned()))?;
            Ok(guard.get(device_code).cloned())
        })
    }

    fn revoke_device_code<'a>(&'a self, code_id: &'a str) -> RepoFuture<'a, Result<(), RepositoryError>> {
        Box::pin(async move {
            let mut guard = self
                .revoked
                .write()
                .map_err(|_| RepositoryError::Storage("device code repository lock poisoned".to_owned()))?;
            guard.insert(code_id.to_owned());
            Ok(())
        })
    }

    fn is_device_code_revoked<'a>(
        &'a self,
        code_id: &'a str,
    ) -> RepoFuture<'a, Result<bool, RepositoryError>> {
        Box::pin(async move {
            let guard = self
                .revoked
                .read()
                .map_err(|_| RepositoryError::Storage("device code repository lock poisoned".to_owned()))?;
            Ok(guard.contains(code_id))
        })
    }
}

#[derive(Debug, Default)]
struct Families {
    roots: HashMap<String, String>,
    closed: HashSet<String>,
    pairs: HashMap<String, Vec<IssuedTokenPair>>,
}
