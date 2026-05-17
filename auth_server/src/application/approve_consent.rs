//! Persist the user's consent for a given `(user, client)` pair and
//! issue the `authorization_code` artefact bound to it.
//!
//! Consent is keyed on `(user_id, client_id)`; re-consent replaces the
//! previous grant. The authorization code is single-use and short-lived
//! (RFC 6749 §4.1.2 recommends ≤10 minutes).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use thiserror::Error;

use crate::application::authorization_request::AuthorizationRequest;
use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeValue};
use crate::domain::consent::Consent;
use crate::domain::error::RepositoryError;
use crate::domain::repository::{AuthorizationCodeRepository, ConsentRepository};
use crate::domain::user::UserId;

#[derive(Debug, Error)]
pub enum ApproveConsentError {
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, Clone)]
pub struct ApproveConsentUseCase {
    consents: Arc<dyn ConsentRepository>,
    codes: Arc<dyn AuthorizationCodeRepository>,
}

impl ApproveConsentUseCase {
    #[must_use]
    pub fn new(
        consents: Arc<dyn ConsentRepository>,
        codes: Arc<dyn AuthorizationCodeRepository>,
    ) -> Self {
        Self { consents, codes }
    }

    /// Store consent and issue an authorization code.
    ///
    /// # Errors
    /// [`ApproveConsentError::Repository`] if either repository write fails.
    pub async fn execute(
        &self,
        user_id: UserId,
        request: AuthorizationRequest,
        code_value: AuthorizationCodeValue,
        now: SystemTime,
        code_ttl: Duration,
    ) -> Result<AuthorizationCode, ApproveConsentError> {
        let consent = Consent::new(
            user_id.clone(),
            request.client_id.clone(),
            request.scopes.clone(),
            now,
        );
        self.consents.save(consent).await?;

        let code = AuthorizationCode::issue(
            code_value,
            request.client_id,
            user_id,
            request.redirect_uri,
            request.scopes,
            now,
            code_ttl,
        );
        self.codes.store(code.clone()).await?;
        Ok(code)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::client::{ClientId, RedirectUri};
    use crate::domain::scope::{Scope, ScopeSet};
    use crate::infrastructure::memory::{
        InMemoryAuthorizationCodeRepository, InMemoryConsentRepository,
    };

    fn scopes(tokens: &[&str]) -> ScopeSet {
        ScopeSet::collect_unique(tokens.iter().map(|t| Scope::new(*t).expect("valid")))
    }

    fn request() -> AuthorizationRequest {
        AuthorizationRequest {
            client_id: ClientId::new("c").expect("non-empty"),
            redirect_uri: RedirectUri::new("https://app.example/cb").expect("valid"),
            scopes: scopes(&["openid", "profile"]),
            state: Some("xyz".into()),
        }
    }

    #[tokio::test]
    async fn persists_consent_and_stores_code() {
        let consents = Arc::new(InMemoryConsentRepository::new());
        let codes = Arc::new(InMemoryAuthorizationCodeRepository::new());
        let uc = ApproveConsentUseCase::new(consents.clone(), codes.clone());

        let user = UserId::new("u").expect("non-empty");
        let code_value = AuthorizationCodeValue::new("code-1").expect("non-empty");
        let issued = uc
            .execute(
                user.clone(),
                request(),
                code_value.clone(),
                SystemTime::UNIX_EPOCH,
                Duration::from_mins(5),
            )
            .await
            .unwrap();
        assert_eq!(issued.code(), &code_value);
        assert_eq!(issued.user_id().as_str(), "u");

        let stored = consents
            .find(&user, &ClientId::new("c").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.scopes(), &scopes(&["openid", "profile"]));
    }
}
