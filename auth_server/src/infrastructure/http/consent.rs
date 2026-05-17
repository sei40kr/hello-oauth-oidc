//! `POST /consent` handler.

use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::application::pending::PendingId;
use crate::infrastructure::http::authorize::{
    active_user, deny_redirect, issue_code_and_redirect, load_pending,
};
use crate::infrastructure::http::html::error_page;
use crate::infrastructure::http::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ConsentForm {
    pub pending_id: String,
    pub decision: String,
}

pub async fn post_consent(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<ConsentForm>,
) -> Response {
    let Ok(pending_id) = PendingId::new(form.pending_id) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "missing or empty pending request id.",
        );
    };
    let Some(user_id) = active_user(&state, &jar).await else {
        return error_page(
            StatusCode::UNAUTHORIZED,
            "your session expired. Please start again.",
        );
    };
    let pending = match load_pending(&state, &pending_id).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let request = pending.into_request();
    if form.decision == "approve" {
        return issue_code_and_redirect(&state, &pending_id, request, user_id).await;
    }
    let _ = state.pending.delete(&pending_id).await;
    deny_redirect(request.state.as_deref(), &request.redirect_uri)
}
