//! In-memory [`ClientRepository`].
//!
//! The domain trait only specifies reads — registration is treated as
//! configuration. The concrete adapter still needs a way to *load* the
//! configured allow-list, so this type exposes an inherent [`insert`]
//! method outside the trait.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::domain::client::{Client, ClientId};
use crate::domain::error::RepositoryError;
use crate::domain::repository::ClientRepository;
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryClientRepository {
    by_id: Mutex<HashMap<ClientId, Client>>,
}

impl InMemoryClientRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a configured client. Re-inserting the same id replaces
    /// the previous record.
    pub fn insert(&self, client: Client) {
        lock(&self.by_id).insert(client.id().clone(), client);
    }
}

#[async_trait]
impl ClientRepository for InMemoryClientRepository {
    async fn find_by_id(&self, id: &ClientId) -> Result<Option<Client>, RepositoryError> {
        Ok(lock(&self.by_id).get(id).cloned())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::client::{RedirectUri, RedirectUris};
    use crate::domain::scope::ScopeSet;

    fn sample(id: &str) -> Client {
        Client::public(
            ClientId::new(id).expect("non-empty"),
            RedirectUris::new(vec![
                RedirectUri::new("https://app.example/cb").expect("valid"),
            ])
            .expect("non-empty"),
            ScopeSet::new(),
        )
    }

    #[tokio::test]
    async fn insert_then_find_by_id() {
        let repo = InMemoryClientRepository::new();
        repo.insert(sample("c1"));

        let found = repo
            .find_by_id(&ClientId::new("c1").unwrap())
            .await
            .unwrap();
        assert!(found.is_some());
    }

    #[tokio::test]
    async fn find_unknown_returns_none() {
        let repo = InMemoryClientRepository::new();
        let found = repo
            .find_by_id(&ClientId::new("ghost").unwrap())
            .await
            .unwrap();
        assert!(found.is_none());
    }
}
