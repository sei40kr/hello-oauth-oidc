//! HTML rendering for the login / consent / error screens.
//!
//! Templates live in `auth_server/templates/` and are compiled in by
//! Askama, which also auto-escapes every interpolation.

use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

use crate::domain::scope::ScopeSet;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    pending_id: &'a str,
    error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentTemplate<'a> {
    pending_id: &'a str,
    client_id: &'a str,
    scopes: Vec<&'a str>,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate<'a> {
    message: &'a str,
}

fn render<T: Template>(status: StatusCode, t: &T) -> Response {
    t.render().map_or_else(
        |_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<h1>Authorization error</h1><p>internal template error.</p>"),
            )
                .into_response()
        },
        |body| (status, Html(body)).into_response(),
    )
}

#[must_use]
pub fn login_page(pending_id: &str, error: Option<&str>) -> Response {
    render(StatusCode::OK, &LoginTemplate { pending_id, error })
}

#[must_use]
pub fn consent_page(pending_id: &str, client_id: &str, scopes: &ScopeSet) -> Response {
    let scopes: Vec<&str> = scopes
        .iter()
        .map(crate::domain::scope::Scope::as_str)
        .collect();
    render(
        StatusCode::OK,
        &ConsentTemplate {
            pending_id,
            client_id,
            scopes,
        },
    )
}

#[must_use]
pub fn error_page(status: StatusCode, message: &str) -> Response {
    render(status, &ErrorTemplate { message })
}
