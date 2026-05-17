//! In-memory [`LoginSessionRepository`].

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::application::session::{LoginSession, LoginSessionRepository, SessionId};
use crate::domain::error::RepositoryError;
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryLoginSessionRepository {
    by_id: Mutex<HashMap<SessionId, LoginSession>>,
}

impl InMemoryLoginSessionRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl LoginSessionRepository for InMemoryLoginSessionRepository {
    async fn create(&self, session: LoginSession) -> Result<(), RepositoryError> {
        match lock(&self.by_id).entry(session.id().clone()) {
            Entry::Occupied(_) => Err(RepositoryError::Conflict),
            Entry::Vacant(slot) => {
                slot.insert(session);
                Ok(())
            }
        }
    }

    async fn find(&self, id: &SessionId) -> Result<Option<LoginSession>, RepositoryError> {
        Ok(lock(&self.by_id).get(id).cloned())
    }

    async fn delete(&self, id: &SessionId) -> Result<(), RepositoryError> {
        lock(&self.by_id).remove(id);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::domain::user::UserId;

    fn sample(id: &str) -> LoginSession {
        LoginSession::establish(
            SessionId::new(id).expect("non-empty"),
            UserId::new("u").expect("non-empty"),
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(1),
        )
    }

    #[tokio::test]
    async fn create_then_find() {
        let repo = InMemoryLoginSessionRepository::new();
        repo.create(sample("s1")).await.unwrap();

        let id = SessionId::new("s1").unwrap();
        assert!(repo.find(&id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn create_rejects_duplicate_id() {
        let repo = InMemoryLoginSessionRepository::new();
        repo.create(sample("s1")).await.unwrap();
        let err = repo.create(sample("s1")).await.unwrap_err();
        assert!(matches!(err, RepositoryError::Conflict));
    }

    #[tokio::test]
    async fn delete_unknown_is_idempotent() {
        let repo = InMemoryLoginSessionRepository::new();
        let id = SessionId::new("never-created").unwrap();
        repo.delete(&id).await.unwrap();
    }
}
