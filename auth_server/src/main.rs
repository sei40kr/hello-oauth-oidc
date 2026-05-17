//! `auth_server` binary entry point.
//!
//! Composes the in-memory adapters, seeds one dev user + client, and
//! serves the `/authorize`, `/login`, and `/consent` routes on
//! `127.0.0.1:8080`.

use std::error::Error;
use std::sync::Arc;

use auth_server::application::approve_consent::ApproveConsentUseCase;
use auth_server::application::authenticate_user::AuthenticateUserUseCase;
use auth_server::application::find_prior_consent::FindPriorConsentUseCase;
use auth_server::application::password::PasswordVerifier;
use auth_server::application::pending::PendingAuthorizationRepository;
use auth_server::application::resolve_authorization_client::ResolveAuthorizationClientUseCase;
use auth_server::application::session::LoginSessionRepository;
use auth_server::domain::repository::{
    AuthorizationCodeRepository, ClientRepository, ConsentRepository, UserRepository,
};
use auth_server::infrastructure::crypto::PlaintextPasswordVerifier;
use auth_server::infrastructure::memory::{
    InMemoryAuthorizationCodeRepository, InMemoryClientRepository, InMemoryConsentRepository,
    InMemoryLoginSessionRepository, InMemoryPendingAuthorizationRepository, InMemoryUserRepository,
    seed::{dev_client, dev_user},
};
use auth_server::{AppConfig, AppState, router};

const BIND_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let users = Arc::new(InMemoryUserRepository::new());
    users.save(&dev_user()).await?;
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(dev_client());

    let sessions = Arc::new(InMemoryLoginSessionRepository::new());
    let pending = Arc::new(InMemoryPendingAuthorizationRepository::new());
    let consents = Arc::new(InMemoryConsentRepository::new());
    let codes = Arc::new(InMemoryAuthorizationCodeRepository::new());
    let password_verifier: Arc<dyn PasswordVerifier> = Arc::new(PlaintextPasswordVerifier::new());

    let resolve_authorization_client =
        ResolveAuthorizationClientUseCase::new(clients.clone() as Arc<dyn ClientRepository>);
    let authenticate_user = AuthenticateUserUseCase::new(
        users.clone() as Arc<dyn UserRepository>,
        sessions.clone() as Arc<dyn LoginSessionRepository>,
        password_verifier,
    );
    let approve_consent = ApproveConsentUseCase::new(
        consents.clone() as Arc<dyn ConsentRepository>,
        codes as Arc<dyn AuthorizationCodeRepository>,
    );
    let find_prior_consent = FindPriorConsentUseCase::new(consents as Arc<dyn ConsentRepository>);

    let state = AppState {
        resolve_authorization_client,
        authenticate_user,
        approve_consent,
        find_prior_consent,
        sessions: sessions as Arc<dyn LoginSessionRepository>,
        pending: pending as Arc<dyn PendingAuthorizationRepository>,
        config: AppConfig::default(),
    };

    let listener = tokio::net::TcpListener::bind(BIND_ADDR).await?;
    println!("auth_server listening on http://{BIND_ADDR}");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
