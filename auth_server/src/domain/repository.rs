//! Repository interfaces for domain aggregates.
//!
//! The Entities ring specifies *what* it needs to persist and look up;
//! outer-ring adapters provide the *how*. Every trait is `async` (via
//! [`async_trait`]) and returns
//! [`RepositoryError`](crate::domain::error::RepositoryError), so concrete
//! drivers (Postgres, Redis, in-memory) can map their native errors at
//! the boundary without leaking implementation types inward.

use async_trait::async_trait;

use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeValue};
use crate::domain::client::{Client, ClientId};
use crate::domain::consent::Consent;
use crate::domain::error::RepositoryError;
use crate::domain::token::{RefreshToken, RefreshTokenValue};
use crate::domain::user::{User, UserId, Username};

/// Reads and writes for [`User`] aggregates.
#[async_trait]
pub trait UserRepository: Send + Sync + std::fmt::Debug {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, RepositoryError>;

    async fn find_by_username(&self, username: &Username) -> Result<Option<User>, RepositoryError>;

    /// Insert or update. Implementations decide whether to enforce
    /// `Conflict` on insert-of-duplicate or behave idempotently.
    async fn save(&self, user: &User) -> Result<(), RepositoryError>;
}

/// Reads for the registered [`Client`] allow-list. Writes (registration)
/// are out of scope for now — this server treats client registration as
/// configuration.
#[async_trait]
pub trait ClientRepository: Send + Sync + std::fmt::Debug {
    async fn find_by_id(&self, id: &ClientId) -> Result<Option<Client>, RepositoryError>;
}

/// Single-use store for [`AuthorizationCode`] aggregates.
///
/// Implementations MUST make `consume` atomic with respect to concurrent
/// callers: a second redemption of the same code MUST return `None` (or
/// equivalent). RFC 6749 §4.1.2 (and §10.5) require single-use semantics.
#[async_trait]
pub trait AuthorizationCodeRepository: Send + Sync + std::fmt::Debug {
    /// Persist a freshly issued code.
    async fn store(&self, code: AuthorizationCode) -> Result<(), RepositoryError>;

    /// Atomically fetch *and remove* the code. Returns `None` if the code
    /// is unknown or has already been consumed.
    async fn consume(
        &self,
        value: &AuthorizationCodeValue,
    ) -> Result<Option<AuthorizationCode>, RepositoryError>;
}

/// Refresh-token persistence + revocation.
#[async_trait]
pub trait RefreshTokenRepository: Send + Sync + std::fmt::Debug {
    async fn store(&self, token: RefreshToken) -> Result<(), RepositoryError>;

    async fn find(
        &self,
        value: &RefreshTokenValue,
    ) -> Result<Option<RefreshToken>, RepositoryError>;

    /// Revoke (delete) by value. Idempotent: revoking an unknown token is
    /// not an error.
    async fn revoke(&self, value: &RefreshTokenValue) -> Result<(), RepositoryError>;
}

/// Persistent record of which scopes a user has previously granted to a
/// client. Keyed by `(user_id, client_id)`.
#[async_trait]
pub trait ConsentRepository: Send + Sync + std::fmt::Debug {
    async fn find(
        &self,
        user_id: &UserId,
        client_id: &ClientId,
    ) -> Result<Option<Consent>, RepositoryError>;

    /// Insert or replace the consent record for `(user, client)`.
    async fn save(&self, consent: Consent) -> Result<(), RepositoryError>;

    /// Idempotent: revoking a non-existent consent is not an error.
    async fn revoke(&self, user_id: &UserId, client_id: &ClientId) -> Result<(), RepositoryError>;
}
