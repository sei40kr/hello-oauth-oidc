//! In-memory [`RefreshTokenRepository`].

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::domain::error::RepositoryError;
use crate::domain::repository::RefreshTokenRepository;
use crate::domain::token::{RefreshToken, RefreshTokenValue};
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryRefreshTokenRepository {
    by_value: Mutex<HashMap<RefreshTokenValue, RefreshToken>>,
}

impl InMemoryRefreshTokenRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefreshTokenRepository for InMemoryRefreshTokenRepository {
    async fn store(&self, token: RefreshToken) -> Result<(), RepositoryError> {
        lock(&self.by_value).insert(token.value().clone(), token);
        Ok(())
    }

    async fn find(
        &self,
        value: &RefreshTokenValue,
    ) -> Result<Option<RefreshToken>, RepositoryError> {
        Ok(lock(&self.by_value).get(value).cloned())
    }

    async fn revoke(&self, value: &RefreshTokenValue) -> Result<(), RepositoryError> {
        lock(&self.by_value).remove(value);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::domain::client::ClientId;
    use crate::domain::scope::ScopeSet;
    use crate::domain::user::UserId;

    fn sample(value: &str) -> RefreshToken {
        RefreshToken::issue(
            RefreshTokenValue::new(value).expect("non-empty"),
            ClientId::new("c").expect("non-empty"),
            UserId::new("u").expect("non-empty"),
            ScopeSet::new(),
            SystemTime::UNIX_EPOCH,
            Duration::from_hours(1),
        )
    }

    #[tokio::test]
    async fn store_then_find() {
        let repo = InMemoryRefreshTokenRepository::new();
        repo.store(sample("rt-1")).await.unwrap();

        let value = RefreshTokenValue::new("rt-1").unwrap();
        assert!(repo.find(&value).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn revoke_then_find_returns_none() {
        let repo = InMemoryRefreshTokenRepository::new();
        repo.store(sample("rt-1")).await.unwrap();
        let value = RefreshTokenValue::new("rt-1").unwrap();

        repo.revoke(&value).await.unwrap();
        assert!(repo.find(&value).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn revoke_unknown_is_idempotent() {
        let repo = InMemoryRefreshTokenRepository::new();
        let value = RefreshTokenValue::new("never-issued").unwrap();
        repo.revoke(&value).await.unwrap();
        repo.revoke(&value).await.unwrap();
    }
}
