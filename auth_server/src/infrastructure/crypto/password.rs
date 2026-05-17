//! Development-only [`PasswordVerifier`].
//!
//! Matches the `"plaintext:<password>"` format produced by
//! [`crate::infrastructure::memory::seed`]. A real deployment would
//! plug in an Argon2 / bcrypt verifier behind the same trait.

use crate::application::password::PasswordVerifier;
use crate::domain::user::{HashedPassword, RawPassword};

/// Prefix that marks a `"plaintext:…"` development hash.
const PLAINTEXT_PREFIX: &str = "plaintext:";

#[derive(Debug, Default, Clone, Copy)]
pub struct PlaintextPasswordVerifier;

impl PlaintextPasswordVerifier {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl PasswordVerifier for PlaintextPasswordVerifier {
    fn verify(&self, raw: &RawPassword, hash: &HashedPassword) -> bool {
        hash.as_str()
            .strip_prefix(PLAINTEXT_PREFIX)
            .is_some_and(|expected| expected == raw.expose_secret())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn pw(s: &str) -> RawPassword {
        RawPassword::new(s).expect("non-empty")
    }

    fn h(s: &str) -> HashedPassword {
        HashedPassword::from_hash(s).expect("non-empty")
    }

    #[test]
    fn matches_when_prefix_and_value_align() {
        let v = PlaintextPasswordVerifier::new();
        assert!(v.verify(&pw("hunter2"), &h("plaintext:hunter2")));
    }

    #[test]
    fn rejects_mismatched_password() {
        let v = PlaintextPasswordVerifier::new();
        assert!(!v.verify(&pw("hunter2"), &h("plaintext:other")));
    }

    #[test]
    fn rejects_non_plaintext_hashes() {
        let v = PlaintextPasswordVerifier::new();
        assert!(!v.verify(&pw("hunter2"), &h("$argon2id$x")));
    }
}
