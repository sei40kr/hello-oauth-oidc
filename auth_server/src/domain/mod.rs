//! Pure domain layer for the authorization server.
//!
//! Types here express OAuth 2.0 / OIDC domain rules with no awareness of
//! HTTP, persistence, or wire formats. Where possible, rules are enforced by
//! the type system itself — value objects are validated at construction,
//! IDs are distinct newtypes, and aggregates like
//! [`authorization_code::AuthorizationCode`] cannot be built without the
//! fields the spec requires (client, redirect URI, PKCE challenge).
//!
//! Repository *traits* live in [`repository`]; concrete adapters are
//! implemented elsewhere.

pub mod authorization_code;
pub mod client;
pub mod consent;
pub mod error;
pub mod repository;
pub mod scope;
pub mod token;
pub mod user;
