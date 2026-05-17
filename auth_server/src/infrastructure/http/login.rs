//! `POST /login` handler.

use std::time::SystemTime;

use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::application::authenticate_user::AuthenticateUserError;
use crate::application::pending::PendingId;
use crate::application::session::SessionId;
use crate::domain::user::{Credentials, RawPassword, Username};
use crate::infrastructure::http::authorize::{advance_after_login, load_pending};
use crate::infrastructure::http::cookies::session_cookie;
use crate::infrastructure::http::html::{error_page, login_page};
use crate::infrastructure::http::state::AppState;

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub pending_id: String,
    pub username: String,
    pub password: String,
}

pub async fn post_login(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Response {
    let Ok(pending_id) = PendingId::new(form.pending_id) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "missing or empty pending request id.",
        );
    };
    let pending = match load_pending(&state, &pending_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let Ok(username) = Username::new(form.username) else {
        return login_page(
            pending_id.expose(),
            Some("Username and password are required."),
        );
    };
    let Ok(password) = RawPassword::new(form.password) else {
        return login_page(
            pending_id.expose(),
            Some("Username and password are required."),
        );
    };

    let Ok(session_id) = SessionId::new(shared::tokens::random_token(32)) else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error while generating a session.",
        );
    };

    let session = match state
        .authenticate_user
        .execute(
            Credentials { username, password },
            session_id.clone(),
            SystemTime::now(),
            state.config.session_ttl,
        )
        .await
    {
        Ok(s) => s,
        Err(AuthenticateUserError::InvalidCredentials) => {
            return login_page(pending_id.expose(), Some("Invalid username or password."));
        }
        Err(AuthenticateUserError::Repository(_)) => {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error during authentication.",
            );
        }
    };

    let cookie = session_cookie(
        state.config.session_cookie_name,
        &session_id,
        state.config.session_ttl,
    );
    let user_id = session.user_id().clone();
    let next = advance_after_login(&state, &pending_id, pending.into_request(), user_id).await;
    (jar.add(cookie), next).into_response()
}
