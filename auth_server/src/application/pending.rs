//! In-flight `/authorize` request awaiting login + consent.
//!
//! Between `GET /authorize` (request validated) and `POST /consent`
//! (user has decided), the validated request has to be parked
//! somewhere. We give it an opaque [`PendingId`] and hand that id to
//! the browser as a form-bound parameter, so the user can complete
//! `POST /login` → `POST /consent` without re-validating every
//! parameter on every hop.
//!
//! This is application-specific state (not an OAuth protocol artefact),
//! which is why it lives in the Use Cases ring beside
//! [`crate::application::session::LoginSession`].

use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::application::authorization_request::AuthorizationRequest;
use crate::domain::error::{RepositoryError, ValidationError};

/// Opaque pending-request identifier (carried in a form / query param).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PendingId(String);

impl PendingId {
    /// # Errors
    /// [`ValidationError::Empty`] if `value` is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the opaque id. Debug redacts; use only for form / lookup.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PendingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingId(***)")
    }
}

#[derive(Debug, Clone)]
pub struct PendingAuthorization {
    id: PendingId,
    request: AuthorizationRequest,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl PendingAuthorization {
    #[must_use]
    pub fn park(
        id: PendingId,
        request: AuthorizationRequest,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at.checked_add(ttl).unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            id,
            request,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> &PendingId {
        &self.id
    }

    #[must_use]
    pub const fn request(&self) -> &AuthorizationRequest {
        &self.request
    }

    #[must_use]
    pub fn into_request(self) -> AuthorizationRequest {
        self.request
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

/// Short-TTL store for parked authorize requests.
#[async_trait]
pub trait PendingAuthorizationRepository: Send + Sync + std::fmt::Debug {
    async fn create(&self, pending: PendingAuthorization) -> Result<(), RepositoryError>;

    async fn find(&self, id: &PendingId) -> Result<Option<PendingAuthorization>, RepositoryError>;

    /// Idempotent: deleting an unknown id is not an error.
    async fn delete(&self, id: &PendingId) -> Result<(), RepositoryError>;
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::client::{ClientId, RedirectUri};
    use crate::domain::scope::ScopeSet;

    fn sample() -> PendingAuthorization {
        let request = AuthorizationRequest {
            client_id: ClientId::new("c").expect("non-empty"),
            redirect_uri: RedirectUri::new("https://app.example/cb").expect("valid"),
            scopes: ScopeSet::new(),
            state: None,
        };
        PendingAuthorization::park(
            PendingId::new("p").expect("non-empty"),
            request,
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(5),
        )
    }

    #[test]
    fn pending_id_debug_redacts() {
        let id = PendingId::new("abc").expect("non-empty");
        assert_eq!(format!("{id:?}"), "PendingId(***)");
    }

    #[test]
    fn pending_expires_at_exactly_expires_at() {
        let p = sample();
        let exp = p.expires_at();
        assert!(!p.is_expired(exp - Duration::from_nanos(1)));
        assert!(p.is_expired(exp));
        assert!(p.is_expired(exp + Duration::from_nanos(1)));
    }
}
