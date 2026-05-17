//! In-process repository implementations.
//!
//! Each adapter wraps a [`std::sync::Mutex<HashMap<…>>`] keyed by the
//! aggregate's identifier. The critical sections are short, allocation-
//! free, and never `.await`, so holding a sync mutex across an async
//! repository method is sound here.
//!
//! Use these for tests, local development, and the manual end-to-end
//! walkthrough. Production deployments would plug in a real driver
//! against the same trait surface.

use std::sync::{Mutex, MutexGuard};

pub mod authorization_code;
pub mod client;
pub mod consent;
pub mod login_session;
pub mod pending;
pub mod refresh_token;
pub mod seed;
pub mod user;

pub use authorization_code::InMemoryAuthorizationCodeRepository;
pub use client::InMemoryClientRepository;
pub use consent::InMemoryConsentRepository;
pub use login_session::InMemoryLoginSessionRepository;
pub use pending::InMemoryPendingAuthorizationRepository;
pub use refresh_token::InMemoryRefreshTokenRepository;
pub use user::InMemoryUserRepository;

/// Acquire `m`, transparently recovering from a poisoned lock.
///
/// Poisoning only occurs if a previous holder panicked mid-critical-
/// section. The data we keep behind these mutexes is plain owned values
/// (`HashMap`s of `Clone` aggregates), so the post-panic state is still
/// internally consistent — propagating the poison would only force every
/// caller to handle a failure mode the data layer doesn't actually have.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
