//! HTTP driver for the authorization server.
//!
//! Handlers translate between the wire format (URL-encoded query
//! params, HTML forms, cookies, redirects) and the Use Cases ring.
//! Application code does not touch [`axum`], [`http`], or [`cookie`];
//! likewise, this module never reaches inside a use case to do
//! validation it would have done itself.

mod authorize;
mod consent;
mod cookies;
mod html;
mod login;
mod oauth_error;
mod redirect;
mod router;
mod state;

pub use router::router;
pub use state::{AppConfig, AppState};
