//! Look up the registered [`Client`] for an `/authorize` request and
//! confirm the request's `redirect_uri` is on its allow-list.
//!
//! The use case never sees the OAuth wire format — by the time the HTTP
//! layer calls it, `client_id` and `redirect_uri` are already typed.
//! Scope allow-list enforcement (`client.allows_scopes`) is a pure
//! domain check that the presentation layer applies once it has the
//! [`Client`] in hand.

use std::sync::Arc;

use thiserror::Error;

use crate::domain::client::{Client, ClientId, RedirectUri};
use crate::domain::error::RepositoryError;
use crate::domain::repository::ClientRepository;

#[derive(Debug, Error)]
pub enum ResolveAuthorizationClientError {
    /// `client_id` is not registered.
    #[error("client not found")]
    ClientNotFound,
    /// `redirect_uri` does not appear on the client's allow-list. Treated
    /// equivalently to [`Self::ClientNotFound`] by the HTTP layer (never
    /// redirect to an unverified URI per RFC 6749 §4.1.2.1).
    #[error("redirect_uri is not registered for this client")]
    RedirectUriNotRegistered,
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, Clone)]
pub struct ResolveAuthorizationClientUseCase {
    clients: Arc<dyn ClientRepository>,
}

impl ResolveAuthorizationClientUseCase {
    #[must_use]
    pub fn new(clients: Arc<dyn ClientRepository>) -> Self {
        Self { clients }
    }

    /// # Errors
    /// See [`ResolveAuthorizationClientError`].
    pub async fn execute(
        &self,
        client_id: &ClientId,
        redirect_uri: &RedirectUri,
    ) -> Result<Client, ResolveAuthorizationClientError> {
        let client = self
            .clients
            .find_by_id(client_id)
            .await?
            .ok_or(ResolveAuthorizationClientError::ClientNotFound)?;
        if !client.allows_redirect_uri(redirect_uri) {
            return Err(ResolveAuthorizationClientError::RedirectUriNotRegistered);
        }
        Ok(client)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::client::{Client, RedirectUris};
    use crate::domain::scope::{Scope, ScopeSet};
    use crate::infrastructure::memory::InMemoryClientRepository;

    fn scopes(tokens: &[&str]) -> ScopeSet {
        ScopeSet::collect_unique(tokens.iter().map(|t| Scope::new(*t).expect("valid")))
    }

    fn seeded() -> Arc<InMemoryClientRepository> {
        let repo = InMemoryClientRepository::new();
        let client = Client::public(
            ClientId::new("client-demo").expect("valid"),
            RedirectUris::new(vec![
                RedirectUri::new("https://app.example/cb").expect("valid"),
            ])
            .expect("non-empty"),
            scopes(&["openid", "profile"]),
        );
        repo.insert(client);
        Arc::new(repo)
    }

    #[tokio::test]
    async fn returns_client_on_match() {
        let uc = ResolveAuthorizationClientUseCase::new(seeded());
        let client = uc
            .execute(
                &ClientId::new("client-demo").unwrap(),
                &RedirectUri::new("https://app.example/cb").unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(client.id().as_str(), "client-demo");
    }

    #[tokio::test]
    async fn unknown_client_id() {
        let uc = ResolveAuthorizationClientUseCase::new(seeded());
        let err = uc
            .execute(
                &ClientId::new("ghost").unwrap(),
                &RedirectUri::new("https://app.example/cb").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ResolveAuthorizationClientError::ClientNotFound
        ));
    }

    #[tokio::test]
    async fn unregistered_redirect_uri() {
        let uc = ResolveAuthorizationClientUseCase::new(seeded());
        let err = uc
            .execute(
                &ClientId::new("client-demo").unwrap(),
                &RedirectUri::new("https://attacker.example/cb").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ResolveAuthorizationClientError::RedirectUriNotRegistered
        ));
    }
}
