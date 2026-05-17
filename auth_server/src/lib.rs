//! OAuth 2.0 / OIDC Authorization Server.
//!
//! Layered after Clean Architecture (Robert C. Martin). The dependency
//! rule is one-way: outer rings depend on inner rings, never the reverse.
//!
//! - [`domain`] — *Entities* ring. Protocol-level entities and value
//!   objects (users, clients, scopes, authorization codes, tokens,
//!   consent) and the repository interfaces tied to them. No dependency
//!   on HTTP, storage, JSON, or any outer ring.
//! - [`application`] — *Use Cases* ring. Application-specific models and
//!   the boundary interfaces (e.g. [`application::session`]) that outer
//!   adapters implement. May depend on [`domain`], nothing else.
//! - [`infrastructure`] — *Interface Adapters / Frameworks & Drivers*
//!   ring. Concrete implementations of the interfaces above: in-memory
//!   stores today; HTTP handlers, database-backed repositories, and
//!   other drivers later.

pub mod application;
pub mod domain;
pub mod infrastructure;

pub use infrastructure::http::{AppConfig, AppState, router};
