//! Use Cases ring (Clean Architecture).
//!
//! Each use case is one struct with an `execute` method. Shared types
//! (boundary interfaces, request DTOs, ports) live in their own
//! modules. Concrete adapter implementations stay in
//! [`crate::infrastructure`].
//!
//! Use cases:
//!
//! - [`authenticate_user`] — credential check + login-session minting.
//! - [`resolve_authorization_client`] — look up the registered client
//!   and verify the request's `redirect_uri`.
//! - [`approve_consent`] — persist a grant and issue an
//!   `authorization_code`.
//! - [`find_prior_consent`] — look up a previously granted consent.
//!
//! Shared types:
//!
//! - [`authorization_request`] — the typed `/authorize` request shared
//!   by the use cases above.
//! - [`password`] — verifier port consumed by [`authenticate_user`].
//! - [`pending`] — short-lived store of validated authorize requests
//!   awaiting login + consent.
//! - [`session`] — browser-bound login session and its storage
//!   interface.

pub mod approve_consent;
pub mod authenticate_user;
pub mod authorization_request;
pub mod find_prior_consent;
pub mod password;
pub mod pending;
pub mod resolve_authorization_client;
pub mod session;
