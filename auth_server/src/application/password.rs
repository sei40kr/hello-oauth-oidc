//! Password verifier port.
//!
//! The Use Cases ring only knows that *some* implementation can decide
//! whether a plaintext [`RawPassword`] matches a stored
//! [`HashedPassword`]. The concrete algorithm (Argon2, bcrypt, the
//! development `"plaintext:…"` shim) is supplied by an outer-ring adapter.

use crate::domain::user::{HashedPassword, RawPassword};

/// Compare a user-supplied password against a stored hash.
pub trait PasswordVerifier: Send + Sync + std::fmt::Debug {
    /// `true` iff `raw` is the password that produced `hash`.
    fn verify(&self, raw: &RawPassword, hash: &HashedPassword) -> bool;
}
