//! Compose the `/authorize`, `/login`, and `/consent` routes.

use axum::Router;
use axum::routing::{get, post};

use crate::infrastructure::http::authorize::get_authorize;
use crate::infrastructure::http::consent::post_consent;
use crate::infrastructure::http::login::post_login;
use crate::infrastructure::http::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/authorize", get(get_authorize))
        .route("/login", post(post_login))
        .route("/consent", post(post_consent))
        .with_state(state)
}
