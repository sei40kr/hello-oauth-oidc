//! In-memory [`AuthorizationCodeRepository`].
//!
//! The single-use contract from RFC 6749 §4.1.2 / §10.5 is enforced by
//! [`HashMap::remove`]: the first `consume` returns `Some(_)`, every
//! subsequent call for the same value returns `None`.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeValue};
use crate::domain::error::RepositoryError;
use crate::domain::repository::AuthorizationCodeRepository;
use crate::infrastructure::memory::lock;

#[derive(Debug, Default)]
pub struct InMemoryAuthorizationCodeRepository {
    by_value: Mutex<HashMap<AuthorizationCodeValue, AuthorizationCode>>,
}

impl InMemoryAuthorizationCodeRepository {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuthorizationCodeRepository for InMemoryAuthorizationCodeRepository {
    async fn store(&self, code: AuthorizationCode) -> Result<(), RepositoryError> {
        match lock(&self.by_value).entry(code.code().clone()) {
            Entry::Occupied(_) => Err(RepositoryError::Conflict),
            Entry::Vacant(slot) => {
                slot.insert(code);
                Ok(())
            }
        }
    }

    async fn consume(
        &self,
        value: &AuthorizationCodeValue,
    ) -> Result<Option<AuthorizationCode>, RepositoryError> {
        Ok(lock(&self.by_value).remove(value))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::domain::authorization_code::{CodeChallengeMethod, PkceChallenge};
    use crate::domain::client::{ClientId, RedirectUri};
    use crate::domain::scope::ScopeSet;
    use crate::domain::user::UserId;

    fn sample_with(value: &str) -> AuthorizationCode {
        AuthorizationCode::issue(
            AuthorizationCodeValue::new(value).expect("non-empty"),
            ClientId::new("c").expect("non-empty"),
            UserId::new("u").expect("non-empty"),
            RedirectUri::new("https://app.example/cb").expect("valid"),
            ScopeSet::new(),
            PkceChallenge::new(
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                CodeChallengeMethod::S256,
            )
            .expect("valid"),
            None,
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(1),
        )
    }

    #[tokio::test]
    async fn store_then_consume_returns_some_once() {
        let repo = InMemoryAuthorizationCodeRepository::new();
        let code = sample_with("abc");
        let value = code.code().clone();

        repo.store(code).await.unwrap();
        // First redemption succeeds.
        assert!(repo.consume(&value).await.unwrap().is_some());
        // Second redemption of the same value MUST yield `None`.
        assert!(repo.consume(&value).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn store_rejects_duplicate_value() {
        let repo = InMemoryAuthorizationCodeRepository::new();
        repo.store(sample_with("abc")).await.unwrap();

        let err = repo.store(sample_with("abc")).await.unwrap_err();
        assert!(matches!(err, RepositoryError::Conflict));
    }

    #[tokio::test]
    async fn consume_unknown_returns_none() {
        let repo = InMemoryAuthorizationCodeRepository::new();
        let unknown = AuthorizationCodeValue::new("ghost").unwrap();
        assert!(repo.consume(&unknown).await.unwrap().is_none());
    }
}
