//! Authenticate a user against the [`UserRepository`] via the injected
//! [`PasswordVerifier`] and, on success, mint a [`LoginSession`].
//!
//! Unknown-user and wrong-password collapse into a single
//! [`AuthenticateUserError::InvalidCredentials`] — surfacing the
//! distinction would help username enumeration.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use thiserror::Error;

use crate::application::password::PasswordVerifier;
use crate::application::session::{LoginSession, LoginSessionRepository, SessionId};
use crate::domain::error::RepositoryError;
use crate::domain::repository::UserRepository;
use crate::domain::user::Credentials;

#[derive(Debug, Error)]
pub enum AuthenticateUserError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

#[derive(Debug, Clone)]
pub struct AuthenticateUserUseCase {
    users: Arc<dyn UserRepository>,
    sessions: Arc<dyn LoginSessionRepository>,
    password_verifier: Arc<dyn PasswordVerifier>,
}

impl AuthenticateUserUseCase {
    #[must_use]
    pub fn new(
        users: Arc<dyn UserRepository>,
        sessions: Arc<dyn LoginSessionRepository>,
        password_verifier: Arc<dyn PasswordVerifier>,
    ) -> Self {
        Self {
            users,
            sessions,
            password_verifier,
        }
    }

    /// Authenticate `credentials` and establish a session.
    ///
    /// The caller supplies the freshly generated [`SessionId`] and the
    /// current `now` so the use case stays free of ambient time / RNG
    /// dependencies.
    ///
    /// # Errors
    /// - [`AuthenticateUserError::InvalidCredentials`] if the user is
    ///   unknown or the password does not match.
    /// - [`AuthenticateUserError::Repository`] on backing-store failure.
    pub async fn execute(
        &self,
        credentials: Credentials,
        session_id: SessionId,
        now: SystemTime,
        session_ttl: Duration,
    ) -> Result<LoginSession, AuthenticateUserError> {
        let Some(user) = self.users.find_by_username(&credentials.username).await? else {
            return Err(AuthenticateUserError::InvalidCredentials);
        };
        if !self
            .password_verifier
            .verify(&credentials.password, user.password_hash())
        {
            return Err(AuthenticateUserError::InvalidCredentials);
        }
        let session = LoginSession::establish(session_id, user.id().clone(), now, session_ttl);
        self.sessions.create(session.clone()).await?;
        Ok(session)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::repository::UserRepository;
    use crate::domain::user::{HashedPassword, RawPassword, User, UserId, Username};
    use crate::infrastructure::memory::{InMemoryLoginSessionRepository, InMemoryUserRepository};

    #[derive(Debug, Default)]
    struct ExactMatchVerifier;

    impl PasswordVerifier for ExactMatchVerifier {
        fn verify(&self, raw: &RawPassword, hash: &HashedPassword) -> bool {
            hash.as_str() == raw.expose_secret()
        }
    }

    async fn fixture() -> AuthenticateUserUseCase {
        let users = Arc::new(InMemoryUserRepository::new());
        users
            .save(&User::new(
                UserId::new("u1").expect("non-empty"),
                Username::new("alice").expect("non-empty"),
                HashedPassword::from_hash("hunter2").expect("non-empty"),
            ))
            .await
            .unwrap();
        let sessions = Arc::new(InMemoryLoginSessionRepository::new());
        AuthenticateUserUseCase::new(users, sessions, Arc::new(ExactMatchVerifier))
    }

    fn creds(name: &str, password: &str) -> Credentials {
        Credentials {
            username: Username::new(name).expect("non-empty"),
            password: RawPassword::new(password).expect("non-empty"),
        }
    }

    #[tokio::test]
    async fn correct_credentials_mint_a_session() {
        let uc = fixture().await;
        let session = uc
            .execute(
                creds("alice", "hunter2"),
                SessionId::new("s1").unwrap(),
                SystemTime::UNIX_EPOCH,
                Duration::from_hours(1),
            )
            .await
            .unwrap();
        assert_eq!(session.user_id().as_str(), "u1");
    }

    #[tokio::test]
    async fn unknown_username_yields_invalid_credentials() {
        let uc = fixture().await;
        let err = uc
            .execute(
                creds("bob", "hunter2"),
                SessionId::new("s1").unwrap(),
                SystemTime::UNIX_EPOCH,
                Duration::from_hours(1),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AuthenticateUserError::InvalidCredentials));
    }

    #[tokio::test]
    async fn wrong_password_yields_invalid_credentials() {
        let uc = fixture().await;
        let err = uc
            .execute(
                creds("alice", "nope"),
                SessionId::new("s1").unwrap(),
                SystemTime::UNIX_EPOCH,
                Duration::from_hours(1),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AuthenticateUserError::InvalidCredentials));
    }
}
