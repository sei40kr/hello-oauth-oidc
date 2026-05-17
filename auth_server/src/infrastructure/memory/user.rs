//! In-memory [`UserRepository`].

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::domain::error::RepositoryError;
use crate::domain::repository::UserRepository;
use crate::domain::user::{User, UserId, Username};
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryUserRepository {
    by_id: Mutex<HashMap<UserId, User>>,
}

impl InMemoryUserRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl UserRepository for InMemoryUserRepository {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, RepositoryError> {
        Ok(lock(&self.by_id).get(id).cloned())
    }

    async fn find_by_username(
        &self,
        username: &Username,
    ) -> Result<Option<User>, RepositoryError> {
        Ok(lock(&self.by_id)
            .values()
            .find(|u| u.username() == username)
            .cloned())
    }

    async fn save(&self, user: &User) -> Result<(), RepositoryError> {
        lock(&self.by_id).insert(user.id().clone(), user.clone());
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::user::HashedPassword;

    fn sample(id: &str, name: &str) -> User {
        User::new(
            UserId::new(id).expect("non-empty"),
            Username::new(name).expect("non-empty"),
            HashedPassword::from_hash("$argon2id$x").expect("non-empty"),
        )
    }

    #[tokio::test]
    async fn save_then_find_by_id_and_username() {
        let repo = InMemoryUserRepository::new();
        let alice = sample("u1", "alice");
        repo.save(&alice).await.unwrap();

        let by_id = repo.find_by_id(&UserId::new("u1").unwrap()).await.unwrap();
        assert!(by_id.is_some());
        let by_name = repo
            .find_by_username(&Username::new("alice").unwrap())
            .await
            .unwrap();
        assert!(by_name.is_some());
    }

    #[tokio::test]
    async fn unknown_lookups_return_none() {
        let repo = InMemoryUserRepository::new();
        assert!(
            repo.find_by_id(&UserId::new("ghost").unwrap())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.find_by_username(&Username::new("ghost").unwrap())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn save_is_idempotent_upsert() {
        let repo = InMemoryUserRepository::new();
        repo.save(&sample("u1", "alice-old")).await.unwrap();
        repo.save(&sample("u1", "alice-new")).await.unwrap();

        let fetched = repo
            .find_by_id(&UserId::new("u1").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fetched.username().as_str(), "alice-new");
    }
}
