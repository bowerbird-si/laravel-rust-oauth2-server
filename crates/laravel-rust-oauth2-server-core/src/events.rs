//! OAuth 2.0 lifecycle events matching PHP's `RequestEvent`, `RequestAccessTokenEvent`, and `RequestRefreshTokenEvent`.

use std::sync::{Arc, RwLock};

use crate::entities::{AccessToken, RefreshToken};
use crate::http::OAuthRequest;

/// PHP `RequestEvent::CLIENT_AUTHENTICATION_FAILED`.
pub const EVENT_CLIENT_AUTHENTICATION_FAILED: &str = "client.authentication.failed";
/// PHP `RequestEvent::USER_AUTHENTICATION_FAILED`.
pub const EVENT_USER_AUTHENTICATION_FAILED: &str = "user.authentication.failed";
/// PHP `RequestEvent::REFRESH_TOKEN_CLIENT_FAILED`.
pub const EVENT_REFRESH_TOKEN_CLIENT_FAILED: &str = "refresh_token.client.failed";
/// PHP `RequestEvent::ACCESS_TOKEN_ISSUED`.
pub const EVENT_ACCESS_TOKEN_ISSUED: &str = "access_token.issued";
/// PHP `RequestEvent::REFRESH_TOKEN_ISSUED`.
pub const EVENT_REFRESH_TOKEN_ISSUED: &str = "refresh_token.issued";

/// OAuth 2.0 server lifecycle event emitted during authorization and token handling.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum OAuthEvent {
    /// A revoked refresh token was presented again.
    RefreshTokenReused {
        /// Refresh token identifier.
        token_id: String,
        /// Resource owner identifier.
        user_id: Option<String>,
        /// Client identifier.
        client_id: String,
    },
    /// Emitted when client lookup, secret check, or redirect URI validation fails.
    ClientAuthenticationFailed {
        /// Request that triggered the failure.
        request: OAuthRequest,
    },
    /// Emitted when resource owner authentication or device code lookup fails.
    UserAuthenticationFailed {
        /// Request that triggered the failure.
        request: OAuthRequest,
    },
    /// Emitted when a refresh token belongs to a different client than the requester.
    RefreshTokenClientFailed {
        /// Request that triggered the failure.
        request: OAuthRequest,
    },
    /// Emitted when a new access token is issued (`RequestAccessTokenEvent`).
    AccessTokenIssued {
        /// Request that triggered token issuance.
        request: OAuthRequest,
        /// The issued access token entity.
        access_token: AccessToken,
    },
    /// Emitted when a new refresh token is issued (`RequestRefreshTokenEvent`).
    RefreshTokenIssued {
        /// Request that triggered token issuance.
        request: OAuthRequest,
        /// The issued refresh token entity.
        refresh_token: RefreshToken,
    },
}

impl OAuthEvent {
    /// Returns the exact PHP event name string (e.g. `"access_token.issued"`).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::RefreshTokenReused { .. } => "refresh_token.reused",
            Self::ClientAuthenticationFailed { .. } => EVENT_CLIENT_AUTHENTICATION_FAILED,
            Self::UserAuthenticationFailed { .. } => EVENT_USER_AUTHENTICATION_FAILED,
            Self::RefreshTokenClientFailed { .. } => EVENT_REFRESH_TOKEN_CLIENT_FAILED,
            Self::AccessTokenIssued { .. } => EVENT_ACCESS_TOKEN_ISSUED,
            Self::RefreshTokenIssued { .. } => EVENT_REFRESH_TOKEN_ISSUED,
        }
    }
}

/// Listener invoked when an [`OAuthEvent`] is emitted.
pub trait EventListener: Send + Sync {
    /// Handles an emitted OAuth event.
    fn on_event(&self, event: &OAuthEvent);
}

impl<F> EventListener for F
where
    F: Fn(&OAuthEvent) + Send + Sync,
{
    fn on_event(&self, event: &OAuthEvent) {
        (self)(event);
    }
}

type ListenerEntry = (Option<&'static str>, Arc<dyn EventListener>);

/// Thread-safe event emitter corresponding to PHP's `EventEmitting\EventEmitter`.
#[derive(Clone, Default)]
pub struct EventEmitter {
    listeners: Arc<RwLock<Vec<ListenerEntry>>>,
}

impl std::fmt::Debug for EventEmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.listeners.read().map(|l| l.len()).unwrap_or(0);
        f.debug_struct("EventEmitter")
            .field("listener_count", &count)
            .finish()
    }
}

impl EventEmitter {
    /// Creates an empty event emitter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a listener for a specific event name (e.g. [`EVENT_ACCESS_TOKEN_ISSUED`]).
    ///
    /// Mirrors PHP `EventEmitter::addListener($eventName, $listener)`.
    pub fn add_listener(&self, event_name: &'static str, listener: impl EventListener + 'static) {
        if let Ok(mut guard) = self.listeners.write() {
            guard.push((Some(event_name), Arc::new(listener)));
        }
    }

    /// Registers a listener invoked for every emitted [`OAuthEvent`].
    pub fn add_wildcard_listener(&self, listener: impl EventListener + 'static) {
        if let Ok(mut guard) = self.listeners.write() {
            guard.push((None, Arc::new(listener)));
        }
    }

    /// Emits `event` to all matching listeners in registration order.
    pub fn emit(&self, event: OAuthEvent) {
        let snapshot: Vec<Arc<dyn EventListener>> = match self.listeners.read() {
            Ok(guard) => guard
                .iter()
                .filter(|(filter, _)| filter.is_none_or(|name| name == event.name()))
                .map(|(_, l)| Arc::clone(l))
                .collect(),
            Err(_) => return,
        };
        for listener in snapshot {
            listener.on_event(&event);
        }
    }
}
