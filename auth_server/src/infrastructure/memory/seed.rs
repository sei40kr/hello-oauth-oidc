//! Dev / demo seed data.
//!
//! Provides one [`User`] and one [`Client`] so the in-memory server can
//! drive a manual end-to-end flow before any real registration use case
//! exists. The constants here are the credentials a developer types into
//! the demo UI.
//!
//! The password and client-secret values are stored as opaque
//! `"plaintext:…"` strings rather than real Argon2 hashes — password
//! hashing arrives with the login use case, at which point the same
//! identifiers will continue to work against a real verifier.

#![allow(clippy::expect_used, clippy::missing_panics_doc)]

use crate::domain::client::{Client, ClientId, HashedClientSecret, RedirectUri, RedirectUris};
use crate::domain::scope::{Scope, ScopeSet};
use crate::domain::user::{HashedPassword, User, UserId, Username};

pub const DEV_USER_ID: &str = "user-alice";
pub const DEV_USERNAME: &str = "alice";
pub const DEV_USER_PASSWORD: &str = "correct-horse-battery-staple";

pub const DEV_CLIENT_ID: &str = "client-demo";
pub const DEV_CLIENT_SECRET: &str = "demo-secret";
pub const DEV_CLIENT_REDIRECT: &str = "http://localhost:8080/callback";

/// Build the dev user with a placeholder password hash.
#[must_use]
pub fn dev_user() -> User {
    User::new(
        UserId::new(DEV_USER_ID).expect("valid"),
        Username::new(DEV_USERNAME).expect("valid"),
        HashedPassword::from_hash(format!("plaintext:{DEV_USER_PASSWORD}"))
            .expect("non-empty"),
    )
}

/// Build the dev confidential client allowed to request `openid profile email`.
#[must_use]
pub fn dev_client() -> Client {
    let scopes = ScopeSet::collect_unique([
        Scope::new("openid").expect("valid"),
        Scope::new("profile").expect("valid"),
        Scope::new("email").expect("valid"),
    ]);
    let redirect_uris = RedirectUris::new(vec![
        RedirectUri::new(DEV_CLIENT_REDIRECT).expect("valid"),
    ])
    .expect("non-empty");
    Client::confidential(
        ClientId::new(DEV_CLIENT_ID).expect("valid"),
        HashedClientSecret::from_hash(format!("plaintext:{DEV_CLIENT_SECRET}"))
            .expect("non-empty"),
        redirect_uris,
        scopes,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::domain::repository::{ClientRepository, UserRepository};
    use crate::infrastructure::memory::{
        InMemoryClientRepository, InMemoryUserRepository,
    };

    #[tokio::test]
    async fn dev_user_is_findable_after_seeding_repo() {
        let repo = InMemoryUserRepository::new();
        repo.save(&dev_user()).await.unwrap();

        let found = repo
            .find_by_username(&Username::new(DEV_USERNAME).unwrap())
            .await
            .unwrap();
        assert!(found.is_some_and(|u| u.id().as_str() == DEV_USER_ID));
    }

    #[tokio::test]
    async fn dev_client_is_findable_after_seeding_repo() {
        let repo = InMemoryClientRepository::new();
        repo.insert(dev_client());

        let found = repo
            .find_by_id(&ClientId::new(DEV_CLIENT_ID).unwrap())
            .await
            .unwrap();
        assert!(found.is_some());
    }
}
