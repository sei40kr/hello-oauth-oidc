//! Look up a previously granted [`Consent`] for `(user, client)`, used
//! by the `/authorize` flow to decide between auto-issuing a code and
//! prompting the consent screen.

use std::sync::Arc;

use thiserror::Error;

use crate::domain::client::ClientId;
use crate::domain::consent::Consent;
use crate::domain::error::RepositoryError;
use crate::domain::repository::ConsentRepository;
use crate::domain::user::UserId;

#[derive(Debug, Error)]
pub enum FindPriorConsentError {
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, Clone)]
pub struct FindPriorConsentUseCase {
    consents: Arc<dyn ConsentRepository>,
}

impl FindPriorConsentUseCase {
    #[must_use]
    pub fn new(consents: Arc<dyn ConsentRepository>) -> Self {
        Self { consents }
    }

    /// # Errors
    /// [`FindPriorConsentError::Repository`] on backing-store failure.
    pub async fn execute(
        &self,
        user_id: &UserId,
        client_id: &ClientId,
    ) -> Result<Option<Consent>, FindPriorConsentError> {
        Ok(self.consents.find(user_id, client_id).await?)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::infrastructure::memory::InMemoryConsentRepository;

    #[tokio::test]
    async fn returns_none_when_unset() {
        let consents = Arc::new(InMemoryConsentRepository::new());
        let uc = FindPriorConsentUseCase::new(consents);
        let found = uc
            .execute(&UserId::new("u").unwrap(), &ClientId::new("c").unwrap())
            .await
            .unwrap();
        assert!(found.is_none());
    }
}
