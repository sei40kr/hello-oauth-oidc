//! `GET /authorize` handler and the post-validation flow shared with
//! `/login` and `/consent`.
//!
//! The handler does all OAuth wire-format work itself: parse the query,
//! convert string fields into typed domain values, and map any parse
//! failure to the appropriate RFC 6749 §4.1.2.1 error code. Domain
//! lookups (is the client registered? is the redirect URI on its
//! allow-list?) go through the use case ring.

use std::time::SystemTime;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::application::authorization_request::AuthorizationRequest;
use crate::application::pending::{PendingAuthorization, PendingId};
use crate::application::resolve_authorization_client::ResolveAuthorizationClientError;
use crate::domain::authorization_code::AuthorizationCodeValue;
use crate::domain::client::{Client, ClientId, RedirectUri};
use crate::domain::scope::{Scope, ScopeSet};
use crate::domain::user::UserId;
use crate::infrastructure::http::cookies::read_session_id;
use crate::infrastructure::http::html::{consent_page, error_page, login_page};
use crate::infrastructure::http::oauth_error::AuthorizeErrorCode;
use crate::infrastructure::http::redirect::{error_response, success_response};
use crate::infrastructure::http::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
}

/// Bundle of the two fields we parse before contacting any use case.
/// Once the resolve-client use case succeeds, the redirect URI is
/// verified — every later parse error can safely be reported via the
/// OAuth-style redirect.
struct ClientAndRedirect {
    client_id: ClientId,
    redirect_uri: RedirectUri,
}

pub async fn get_authorize(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(pair) = parse_client_and_redirect(&query) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "client_id or redirect_uri is missing or malformed.",
        );
    };

    let client = match state
        .resolve_authorization_client
        .execute(&pair.client_id, &pair.redirect_uri)
        .await
    {
        Ok(c) => c,
        Err(
            ResolveAuthorizationClientError::ClientNotFound
            | ResolveAuthorizationClientError::RedirectUriNotRegistered,
        ) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "client_id or redirect_uri is not registered.",
            );
        }
        Err(ResolveAuthorizationClientError::Repository(_)) => {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error while validating the request.",
            );
        }
    };

    let state_param = query.state.clone();
    let request = match parse_post_redirect(&query, pair, &client) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                &err.redirect_uri,
                err.code,
                err.description,
                state_param.as_deref(),
            );
        }
    };

    let Some(pending_id) = park_request(&state, request.clone()).await else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error while storing the request.",
        );
    };

    if let Some(user_id) = active_user(&state, &jar).await {
        return advance_after_login(&state, &pending_id, request, user_id).await;
    }

    login_page(pending_id.expose(), None)
}

/// Syntactic parse of `client_id` + `redirect_uri`. Returns `None` if
/// either is missing / malformed — never redirect to an unverified URI.
fn parse_client_and_redirect(query: &AuthorizeQuery) -> Option<ClientAndRedirect> {
    let client_id = ClientId::new(query.client_id.clone().unwrap_or_default()).ok()?;
    let redirect_uri = RedirectUri::new(query.redirect_uri.clone().unwrap_or_default()).ok()?;
    Some(ClientAndRedirect {
        client_id,
        redirect_uri,
    })
}

/// OAuth-style error carrying back the redirect URI to send it to.
/// Reached only after the resolve-client use case has confirmed the
/// redirect URI is registered, so it is safe to redirect.
struct PostRedirectError {
    redirect_uri: RedirectUri,
    code: AuthorizeErrorCode,
    description: &'static str,
}

/// Parse every parameter past `client_id` / `redirect_uri`, mapping each
/// failure to the matching RFC 6749 §4.1.2.1 error code.
fn parse_post_redirect(
    query: &AuthorizeQuery,
    pair: ClientAndRedirect,
    client: &Client,
) -> Result<AuthorizationRequest, PostRedirectError> {
    let bail = |code, description| PostRedirectError {
        redirect_uri: pair.redirect_uri.clone(),
        code,
        description,
    };

    if query.response_type.as_deref() != Some("code") {
        return Err(bail(
            AuthorizeErrorCode::UnsupportedResponseType,
            "response_type must be \"code\"",
        ));
    }

    let scopes = match query.scope.as_deref() {
        None | Some("") => {
            return Err(bail(
                AuthorizeErrorCode::InvalidScope,
                "scope parameter is required",
            ));
        }
        Some(s) => parse_scope_list(s).map_err(|_| {
            bail(
                AuthorizeErrorCode::InvalidScope,
                "scope contains an invalid token",
            )
        })?,
    };
    if !client.allows_scopes(&scopes) {
        return Err(bail(
            AuthorizeErrorCode::InvalidScope,
            "requested scope exceeds the client's allow-list",
        ));
    }

    Ok(AuthorizationRequest {
        client_id: pair.client_id,
        redirect_uri: pair.redirect_uri,
        scopes,
        state: query.state.clone(),
    })
}

/// Split a space-delimited `scope` parameter (RFC 6749 §3.3) into a
/// deduplicated [`ScopeSet`].
fn parse_scope_list(s: &str) -> Result<ScopeSet, crate::domain::error::ValidationError> {
    let mut tokens = Vec::new();
    for raw in s.split(' ') {
        if raw.is_empty() {
            continue;
        }
        tokens.push(Scope::new(raw)?);
    }
    Ok(ScopeSet::collect_unique(tokens))
}

/// Persist the validated request as pending.
pub(super) async fn park_request(
    state: &AppState,
    request: AuthorizationRequest,
) -> Option<PendingId> {
    let id_value = shared::tokens::random_token(32);
    let pending_id = PendingId::new(id_value).ok()?;
    let pending = PendingAuthorization::park(
        pending_id.clone(),
        request,
        SystemTime::now(),
        state.config.pending_ttl,
    );
    state.pending.create(pending).await.ok()?;
    Some(pending_id)
}

/// Resolve the user id for an unexpired session cookie, if any.
pub(super) async fn active_user(state: &AppState, jar: &CookieJar) -> Option<UserId> {
    let session_id = read_session_id(jar, state.config.session_cookie_name)?;
    let session = state.sessions.find(&session_id).await.ok().flatten()?;
    if session.is_expired(SystemTime::now()) {
        return None;
    }
    Some(session.user_id().clone())
}

/// Decide what to do once a user is authenticated for `pending`:
/// auto-issue if prior consent covers the request, otherwise prompt.
pub(super) async fn advance_after_login(
    state: &AppState,
    pending_id: &PendingId,
    request: AuthorizationRequest,
    user_id: UserId,
) -> Response {
    let covered = match state
        .find_prior_consent
        .execute(&user_id, &request.client_id)
        .await
    {
        Ok(Some(c)) => c.covers(&request.scopes),
        Ok(None) => false,
        Err(_) => {
            return error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error while reading consent.",
            );
        }
    };
    if covered {
        return issue_code_and_redirect(state, pending_id, request, user_id).await;
    }
    let client_id = request.client_id.as_str().to_owned();
    let scopes = request.scopes.clone();
    consent_page(pending_id.expose(), &client_id, &scopes)
}

/// Save the consent grant, issue a code, and redirect back to the client.
pub(super) async fn issue_code_and_redirect(
    state: &AppState,
    pending_id: &PendingId,
    request: AuthorizationRequest,
    user_id: UserId,
) -> Response {
    let redirect_uri = request.redirect_uri.clone();
    let state_param = request.state.clone();
    let code_token = shared::tokens::authorization_code();
    let Ok(code_value) = AuthorizationCodeValue::new(code_token) else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error while generating the code.",
        );
    };
    match state
        .approve_consent
        .execute(
            user_id,
            request,
            code_value.clone(),
            SystemTime::now(),
            state.config.code_ttl,
        )
        .await
    {
        Ok(_) => {
            let _ = state.pending.delete(pending_id).await;
            success_response(&redirect_uri, code_value.as_str(), state_param.as_deref())
        }
        Err(_) => error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error while issuing the code.",
        ),
    }
}

/// Used by `/consent` for the deny path.
pub(super) fn deny_redirect(state_param: Option<&str>, redirect_uri: &RedirectUri) -> Response {
    error_response(
        redirect_uri,
        AuthorizeErrorCode::AccessDenied,
        "user denied consent",
        state_param,
    )
}

/// Load an unexpired pending authorization by id; render an error page
/// if the row is unknown or has timed out.
pub(super) async fn load_pending(
    state: &AppState,
    pending_id: &PendingId,
) -> Result<crate::application::pending::PendingAuthorization, Response> {
    match state.pending.find(pending_id).await {
        Ok(Some(p)) if !p.is_expired(SystemTime::now()) => Ok(p),
        Ok(Some(_)) => {
            let _ = state.pending.delete(pending_id).await;
            Err(error_page(
                StatusCode::BAD_REQUEST,
                "this authorization request has expired. Please start again.",
            ))
        }
        Ok(None) => Err(error_page(
            StatusCode::BAD_REQUEST,
            "this authorization request is unknown. Please start again.",
        )),
        Err(_) => Err(error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error while loading the request.",
        )),
    }
}
