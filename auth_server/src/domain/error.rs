//! Domain-level errors.
//!
//! [`ValidationError`] is raised by value-object constructors when an input
//! breaks an invariant (empty username, malformed redirect URI, etc.).
//! [`RepositoryError`] is the abstract failure mode that repository traits
//! return — concrete adapters map their underlying errors (sqlx, redis, …)
//! into this enum so the application layer stays storage-agnostic.

use thiserror::Error;

/// Invariant violations detected when constructing a value object.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum ValidationError {
    #[error("value must not be empty")]
    Empty,
    #[error("value is shorter than the minimum allowed length")]
    TooShort,
    #[error("value exceeds the maximum allowed length")]
    TooLong,
    #[error("redirect URI is not a syntactically valid absolute URI")]
    InvalidRedirectUri,
    #[error("scope token contains characters outside the OAuth scope grammar")]
    InvalidScope,
}

/// Failure shape exposed by repository traits to the application layer.
#[derive(Debug, Error)]
pub enum RepositoryError {
    #[error("a record with the same identity already exists")]
    Conflict,
    #[error(transparent)]
    Backend(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl RepositoryError {
    /// Wrap any concrete backend error (database driver, cache client, …)
    /// into [`RepositoryError::Backend`] so domain code never sees the
    /// implementation type. Suitable for `.map_err(RepositoryError::backend)`.
    pub fn backend<E>(err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Backend(Box::new(err))
    }
}
