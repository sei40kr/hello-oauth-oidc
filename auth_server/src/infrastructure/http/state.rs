//! Shared application state plumbed through the [`axum::Router`].

use std::sync::Arc;
use std::time::Duration;

use crate::application::approve_consent::ApproveConsentUseCase;
use crate::application::authenticate_user::AuthenticateUserUseCase;
use crate::application::find_prior_consent::FindPriorConsentUseCase;
use crate::application::pending::PendingAuthorizationRepository;
use crate::application::resolve_authorization_client::ResolveAuthorizationClientUseCase;
use crate::application::session::LoginSessionRepository;

/// Tunable HTTP-layer configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// TTL for the [`crate::application::session::LoginSession`] cookie.
    pub session_ttl: Duration,
    /// TTL for an in-flight [`crate::application::pending::PendingAuthorization`].
    pub pending_ttl: Duration,
    /// TTL for an issued authorization code (RFC 6749 §4.1.2 recommends ≤10 min).
    pub code_ttl: Duration,
    /// Name of the session cookie (defaults to `auth_session`).
    pub session_cookie_name: &'static str,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_hours(1),
            pending_ttl: Duration::from_mins(5),
            code_ttl: Duration::from_mins(1),
            session_cookie_name: "auth_session",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppState {
    pub resolve_authorization_client: ResolveAuthorizationClientUseCase,
    pub authenticate_user: AuthenticateUserUseCase,
    pub approve_consent: ApproveConsentUseCase,
    pub find_prior_consent: FindPriorConsentUseCase,
    pub sessions: Arc<dyn LoginSessionRepository>,
    pub pending: Arc<dyn PendingAuthorizationRepository>,
    pub config: AppConfig,
}
