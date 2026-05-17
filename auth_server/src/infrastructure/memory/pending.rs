//! In-memory [`PendingAuthorizationRepository`].

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::application::pending::{
    PendingAuthorization, PendingAuthorizationRepository, PendingId,
};
use crate::domain::error::RepositoryError;
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryPendingAuthorizationRepository {
    by_id: Mutex<HashMap<PendingId, PendingAuthorization>>,
}

impl InMemoryPendingAuthorizationRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl PendingAuthorizationRepository for InMemoryPendingAuthorizationRepository {
    async fn create(&self, pending: PendingAuthorization) -> Result<(), RepositoryError> {
        match lock(&self.by_id).entry(pending.id().clone()) {
            Entry::Occupied(_) => Err(RepositoryError::Conflict),
            Entry::Vacant(slot) => {
                slot.insert(pending);
                Ok(())
            }
        }
    }

    async fn find(&self, id: &PendingId) -> Result<Option<PendingAuthorization>, RepositoryError> {
        Ok(lock(&self.by_id).get(id).cloned())
    }

    async fn delete(&self, id: &PendingId) -> Result<(), RepositoryError> {
        lock(&self.by_id).remove(id);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::application::authorization_request::AuthorizationRequest;
    use crate::domain::client::{ClientId, RedirectUri};
    use crate::domain::scope::ScopeSet;

    fn sample(id: &str) -> PendingAuthorization {
        let request = AuthorizationRequest {
            client_id: ClientId::new("c").expect("non-empty"),
            redirect_uri: RedirectUri::new("https://app.example/cb").expect("valid"),
            scopes: ScopeSet::new(),
            state: None,
        };
        PendingAuthorization::park(
            PendingId::new(id).expect("non-empty"),
            request,
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(5),
        )
    }

    #[tokio::test]
    async fn create_then_find() {
        let repo = InMemoryPendingAuthorizationRepository::new();
        repo.create(sample("p1")).await.unwrap();
        let id = PendingId::new("p1").unwrap();
        assert!(repo.find(&id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn create_rejects_duplicate_id() {
        let repo = InMemoryPendingAuthorizationRepository::new();
        repo.create(sample("p1")).await.unwrap();
        let err = repo.create(sample("p1")).await.unwrap_err();
        assert!(matches!(err, RepositoryError::Conflict));
    }

    #[tokio::test]
    async fn delete_unknown_is_idempotent() {
        let repo = InMemoryPendingAuthorizationRepository::new();
        let id = PendingId::new("never-created").unwrap();
        repo.delete(&id).await.unwrap();
    }
}
