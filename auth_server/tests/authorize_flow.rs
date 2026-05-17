//! End-to-end exercise of `GET /authorize` → `POST /login` →
//! `POST /consent`, driven directly against the assembled
//! [`axum::Router`] (no socket).
//!
//! The goal is to lock in the wire-level contract of issue #5:
//! validation errors redirect with `error` / `error_description`, the
//! login form is server-rendered, the cookie is set by `/login`, and
//! the authorization code lands at the registered `redirect_uri`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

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
    seed::{
        DEV_CLIENT_ID, DEV_CLIENT_REDIRECT, DEV_USER_PASSWORD, DEV_USERNAME, dev_client, dev_user,
    },
};
use auth_server::{AppConfig, AppState, router};

async fn fixture() -> Router {
    let users = Arc::new(InMemoryUserRepository::new());
    users.save(&dev_user()).await.unwrap();
    let clients = Arc::new(InMemoryClientRepository::new());
    clients.insert(dev_client());
    let sessions = Arc::new(InMemoryLoginSessionRepository::new());
    let pending = Arc::new(InMemoryPendingAuthorizationRepository::new());
    let consents = Arc::new(InMemoryConsentRepository::new());
    let codes = Arc::new(InMemoryAuthorizationCodeRepository::new());
    let verifier: Arc<dyn PasswordVerifier> = Arc::new(PlaintextPasswordVerifier::new());

    let resolve_authorization_client =
        ResolveAuthorizationClientUseCase::new(clients as Arc<dyn ClientRepository>);
    let authenticate_user = AuthenticateUserUseCase::new(
        users as Arc<dyn UserRepository>,
        sessions.clone() as Arc<dyn LoginSessionRepository>,
        verifier,
    );
    let approve_consent = ApproveConsentUseCase::new(
        consents.clone() as Arc<dyn ConsentRepository>,
        codes as Arc<dyn AuthorizationCodeRepository>,
    );
    let find_prior_consent = FindPriorConsentUseCase::new(consents as Arc<dyn ConsentRepository>);

    router(AppState {
        resolve_authorization_client,
        authenticate_user,
        approve_consent,
        find_prior_consent,
        sessions: sessions as Arc<dyn LoginSessionRepository>,
        pending: pending as Arc<dyn PendingAuthorizationRepository>,
        config: AppConfig::default(),
    })
}

fn authorize_url() -> String {
    format!(
        "/authorize?response_type=code&client_id={cid}&redirect_uri={ru}\
&scope=openid+profile&state=xyz",
        cid = DEV_CLIENT_ID,
        ru = urlencode(DEV_CLIENT_REDIRECT),
    )
}

fn urlencode(s: &str) -> String {
    serde_urlencoded::to_string([("x", s)])
        .unwrap()
        .trim_start_matches("x=")
        .to_owned()
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn extract_pending_id(html: &str) -> String {
    let needle = "name=\"pending_id\" value=\"";
    let start = html.find(needle).expect("pending_id present") + needle.len();
    let end = start + html[start..].find('"').expect("value closes");
    html[start..end].to_owned()
}

fn extract_cookie(headers: &header::HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::SET_COOKIE).iter().find_map(|v| {
        let s = v.to_str().ok()?;
        let first = s.split(';').next()?;
        let (k, v) = first.split_once('=')?;
        (k == name).then(|| v.to_owned())
    })
}

#[tokio::test]
async fn unauthenticated_authorize_renders_login_form() {
    let app = fixture().await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri(authorize_url())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Sign in"));
    assert!(body.contains("name=\"pending_id\""));
}

#[tokio::test]
async fn unknown_client_renders_error_page_not_redirect() {
    let app = fixture().await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/authorize?response_type=code&client_id=ghost&redirect_uri={ru}\
&scope=openid&state=xyz",
                    ru = urlencode(DEV_CLIENT_REDIRECT),
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unsupported_response_type_redirects_with_error() {
    let app = fixture().await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/authorize?response_type=token&client_id={cid}&redirect_uri={ru}\
&scope=openid&state=xyz",
                    cid = DEV_CLIENT_ID,
                    ru = urlencode(DEV_CLIENT_REDIRECT),
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(DEV_CLIENT_REDIRECT));
    assert!(loc.contains("error=unsupported_response_type"));
    assert!(loc.contains("state=xyz"));
}

#[tokio::test]
async fn full_flow_issues_code_to_redirect_uri() {
    let app = fixture().await;

    // Step 1: GET /authorize - login form.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let login_html = body_string(resp).await;
    let pending_id = extract_pending_id(&login_html);

    // Step 2: POST /login - cookie + consent page.
    let form = serde_urlencoded::to_string([
        ("pending_id", pending_id.as_str()),
        ("username", DEV_USERNAME),
        ("password", DEV_USER_PASSWORD),
    ])
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = extract_cookie(resp.headers(), "auth_session").expect("session cookie set");
    let consent_html = body_string(resp).await;
    assert!(consent_html.contains("wants to access"));
    let pending_id_after_login = extract_pending_id(&consent_html);
    assert_eq!(pending_id_after_login, pending_id);

    // Step 3: POST /consent (approve) - redirect with code+state to client.
    let form =
        serde_urlencoded::to_string([("pending_id", pending_id.as_str()), ("decision", "approve")])
            .unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/consent")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("auth_session={cookie}"))
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(DEV_CLIENT_REDIRECT));
    assert!(loc.contains("code="));
    assert!(loc.contains("state=xyz"));
}

#[tokio::test]
async fn wrong_password_re_renders_login_with_error() {
    let app = fixture().await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pending_id = extract_pending_id(&body_string(resp).await);

    let form = serde_urlencoded::to_string([
        ("pending_id", pending_id.as_str()),
        ("username", DEV_USERNAME),
        ("password", "wrong-password"),
    ])
    .unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Invalid username or password"));
    assert!(body.contains("Sign in"));
}

#[tokio::test]
async fn deny_redirects_with_access_denied() {
    let app = fixture().await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(authorize_url())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pending_id = extract_pending_id(&body_string(resp).await);

    let form = serde_urlencoded::to_string([
        ("pending_id", pending_id.as_str()),
        ("username", DEV_USERNAME),
        ("password", DEV_USER_PASSWORD),
    ])
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = extract_cookie(resp.headers(), "auth_session").unwrap();
    let _ = body_string(resp).await;

    let form =
        serde_urlencoded::to_string([("pending_id", pending_id.as_str()), ("decision", "deny")])
            .unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/consent")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, format!("auth_session={cookie}"))
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with(DEV_CLIENT_REDIRECT));
    assert!(loc.contains("error=access_denied"));
    assert!(loc.contains("state=xyz"));
}
