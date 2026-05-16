//! Browser-bound login session.
//!
//! `LoginSession` records that a particular browser has already
//! authenticated as a given [`UserId`], so the authorize use case can
//! decide whether to prompt the user again on a subsequent `/authorize`
//! request. The session is identified by an opaque [`SessionId`] that the
//! browser carries in a cookie.
//!
//! This is application-specific state — not an OAuth/OIDC protocol
//! artefact — which is why it lives in the Use Cases ring and not in
//! [`crate::domain`]. The [`LoginSessionRepository`] interface is
//! implemented by an outer-ring adapter (in-memory, database, …).

use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::domain::error::{RepositoryError, ValidationError};
use crate::domain::user::UserId;

/// Opaque browser-bound session identifier (carried in a cookie).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// # Errors
    /// [`ValidationError::Empty`] if `value` is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the opaque session id.
    ///
    /// Debug intentionally redacts; use this only for cookie set-cookie /
    /// lookup, never for logging.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(***)")
    }
}

/// A logged-in browser session bound to a user.
#[derive(Debug, Clone)]
pub struct LoginSession {
    id: SessionId,
    user_id: UserId,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl LoginSession {
    #[must_use]
    pub fn establish(
        id: SessionId,
        user_id: UserId,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at
            .checked_add(ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            id,
            user_id,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> &SessionId {
        &self.id
    }

    #[must_use]
    pub const fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub const fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }
}

/// Browser-bound session store interface.
#[async_trait]
pub trait LoginSessionRepository: Send + Sync {
    async fn create(&self, session: LoginSession) -> Result<(), RepositoryError>;

    async fn find(&self, id: &SessionId) -> Result<Option<LoginSession>, RepositoryError>;

    /// Idempotent: deleting an unknown session is not an error.
    async fn delete(&self, id: &SessionId) -> Result<(), RepositoryError>;
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn session_id_debug_redacts() {
        let id = SessionId::new("abc").expect("non-empty");
        assert_eq!(format!("{id:?}"), "SessionId(***)");
    }

    #[test]
    fn session_expires_at_exactly_expires_at() {
        let s = LoginSession::establish(
            SessionId::new("s").expect("non-empty"),
            UserId::new("u").expect("non-empty"),
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(1),
        );
        let exp = s.expires_at();
        // Just before expiry: still valid.
        assert!(!s.is_expired(exp - Duration::from_nanos(1)));
        // Exactly at expiry: expired (confirms `>=`, not `>`).
        assert!(s.is_expired(exp));
        // After expiry.
        assert!(s.is_expired(exp + Duration::from_nanos(1)));
    }
}
