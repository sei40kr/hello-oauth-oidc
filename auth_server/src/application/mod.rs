//! Use Cases ring (Clean Architecture).
//!
//! Houses application-specific models and the boundary interfaces that
//! outer-ring adapters implement. Concrete implementations of those
//! interfaces (in-memory, database-backed, HTTP handlers, …) live in the
//! `infrastructure` module — not here.
//!
//! Modules:
//!
//! - [`session`] — browser-bound login session and the storage
//!   interface used by the authorize use case to recognise an
//!   already-authenticated browser.

pub mod session;
