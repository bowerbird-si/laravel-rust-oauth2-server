//! Rust port of league/oauth2-server: OAuth 2.0 authorization and resource server for Laravel for Rust.
//!
//! Upstream: <https://github.com/thephpleague/oauth2-server>
//!
//! ```
//! assert_eq!(laravel_rust_oauth2_server::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_oauth2_server::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
