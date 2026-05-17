//! In-memory [`ConsentRepository`].
//!
//! Keyed on `(user_id, client_id)`; re-saving for the same pair
//! replaces the previous grant.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::domain::client::ClientId;
use crate::domain::consent::Consent;
use crate::domain::error::RepositoryError;
use crate::domain::repository::ConsentRepository;
use crate::domain::user::UserId;
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryConsentRepository {
    by_subject: Mutex<HashMap<(UserId, ClientId), Consent>>,
}

impl InMemoryConsentRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ConsentRepository for InMemoryConsentRepository {
    async fn find(
        &self,
        user_id: &UserId,
        client_id: &ClientId,
    ) -> Result<Option<Consent>, RepositoryError> {
        Ok(lock(&self.by_subject)
            .get(&(user_id.clone(), client_id.clone()))
            .cloned())
    }

    async fn save(&self, consent: Consent) -> Result<(), RepositoryError> {
        let key = (consent.user_id().clone(), consent.client_id().clone());
        lock(&self.by_subject).insert(key, consent);
        Ok(())
    }

    async fn revoke(
        &self,
        user_id: &UserId,
        client_id: &ClientId,
    ) -> Result<(), RepositoryError> {
        lock(&self.by_subject).remove(&(user_id.clone(), client_id.clone()));
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::domain::scope::{Scope, ScopeSet};

    fn scopes(tokens: &[&str]) -> ScopeSet {
        ScopeSet::collect_unique(tokens.iter().map(|t| Scope::new(*t).expect("valid")))
    }

    fn consent(user: &str, client: &str, granted: &[&str]) -> Consent {
        Consent::new(
            UserId::new(user).expect("non-empty"),
            ClientId::new(client).expect("non-empty"),
            scopes(granted),
            SystemTime::UNIX_EPOCH,
        )
    }

    #[tokio::test]
    async fn save_then_find() {
        let repo = InMemoryConsentRepository::new();
        repo.save(consent("u", "c", &["openid"])).await.unwrap();

        let found = repo
            .find(
                &UserId::new("u").unwrap(),
                &ClientId::new("c").unwrap(),
            )
            .await
            .unwrap();
        assert!(found.is_some_and(|c| c.scopes() == &scopes(&["openid"])));
    }

    #[tokio::test]
    async fn save_replaces_previous_grant_for_same_pair() {
        let repo = InMemoryConsentRepository::new();
        repo.save(consent("u", "c", &["openid"])).await.unwrap();
        repo.save(consent("u", "c", &["openid", "profile"]))
            .await
            .unwrap();

        let found = repo
            .find(
                &UserId::new("u").unwrap(),
                &ClientId::new("c").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.scopes(), &scopes(&["openid", "profile"]));
    }

    #[tokio::test]
    async fn revoke_unknown_is_idempotent() {
        let repo = InMemoryConsentRepository::new();
        repo.revoke(
            &UserId::new("u").unwrap(),
            &ClientId::new("c").unwrap(),
        )
        .await
        .unwrap();
    }
}
