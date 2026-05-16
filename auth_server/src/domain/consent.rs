//! User consent record.
//!
//! A [`Consent`] captures that a given user has granted a given client the
//! given set of scopes at a given moment in time. Repositories typically
//! key on `(user_id, client_id)` — re-consent replaces the previous grant.

use std::time::SystemTime;

use crate::domain::client::ClientId;
use crate::domain::scope::ScopeSet;
use crate::domain::user::UserId;

#[derive(Debug, Clone)]
pub struct Consent {
    user_id: UserId,
    client_id: ClientId,
    scopes: ScopeSet,
    granted_at: SystemTime,
}

impl Consent {
    #[must_use]
    pub const fn new(
        user_id: UserId,
        client_id: ClientId,
        scopes: ScopeSet,
        granted_at: SystemTime,
    ) -> Self {
        Self {
            user_id,
            client_id,
            scopes,
            granted_at,
        }
    }

    #[must_use]
    pub const fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    #[must_use]
    pub const fn scopes(&self) -> &ScopeSet {
        &self.scopes
    }

    #[must_use]
    pub const fn granted_at(&self) -> SystemTime {
        self.granted_at
    }

    /// `true` iff this stored consent already covers `requested`.
    #[must_use]
    pub fn covers(&self, requested: &ScopeSet) -> bool {
        self.scopes.is_superset_of(requested)
    }
}
