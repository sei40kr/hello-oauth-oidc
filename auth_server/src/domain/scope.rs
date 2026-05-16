//! OAuth scope value objects (RFC 6749 §3.3).
//!
//! A single [`Scope`] is one space-free token matching the `scope-token`
//! grammar (`%x21 / %x23-5B / %x5D-7E`). A [`ScopeSet`] is a deduplicated,
//! order-preserving collection.
//!
//! Parsing/rendering the RFC 6749 §3.3 space-delimited *wire* form belongs
//! to the presentation layer — the domain only manipulates [`Scope`] values
//! and [`ScopeSet`] aggregates.

use std::fmt;

use crate::domain::error::ValidationError;

/// One OAuth scope token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope(String);

impl Scope {
    /// # Errors
    /// - [`ValidationError::Empty`] for an empty token.
    /// - [`ValidationError::InvalidScope`] if `value` contains a byte
    ///   outside the RFC 6749 §3.3 `scope-token` grammar.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        if !v.bytes().all(is_scope_token_byte) {
            return Err(ValidationError::InvalidScope);
        }
        Ok(Self(v))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// RFC 6749 §3.3 `scope-token` byte: VCHAR minus `"` and `\`.
const fn is_scope_token_byte(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

/// Ordered, deduplicated set of scopes.
///
/// We keep insertion order so the wire form is deterministic, but
/// `contains` / membership semantics treat it as a set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSet(Vec<Scope>);

impl ScopeSet {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Build from an iterator of [`Scope`]s, deduplicating while preserving
    /// first-seen order.
    pub fn collect_unique<I: IntoIterator<Item = Scope>>(iter: I) -> Self {
        let mut out: Vec<Scope> = Vec::new();
        for s in iter {
            if !out.contains(&s) {
                out.push(s);
            }
        }
        Self(out)
    }

    #[must_use]
    pub fn contains(&self, scope: &Scope) -> bool {
        self.0.contains(scope)
    }

    /// `true` iff every scope in `other` is also in `self`.
    #[must_use]
    pub fn is_superset_of(&self, other: &Self) -> bool {
        other.0.iter().all(|s| self.contains(s))
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Scope> {
        self.0.iter()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }
}

impl<'a> IntoIterator for &'a ScopeSet {
    type Item = &'a Scope;
    type IntoIter = std::slice::Iter<'a, Scope>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn scope_rejects_space_and_quotes() {
        assert_eq!(Scope::new("has space"), Err(ValidationError::InvalidScope));
        assert_eq!(
            Scope::new("has\"quote"),
            Err(ValidationError::InvalidScope)
        );
        assert_eq!(
            Scope::new("has\\backslash"),
            Err(ValidationError::InvalidScope)
        );
    }

    #[test]
    fn scope_accepts_common_tokens() {
        assert!(Scope::new("openid").is_ok());
        assert!(Scope::new("profile").is_ok());
        assert!(Scope::new("urn:example:read").is_ok());
    }

    fn scopes(tokens: &[&str]) -> ScopeSet {
        ScopeSet::collect_unique(tokens.iter().map(|t| Scope::new(*t).expect("valid")))
    }

    #[test]
    fn collect_unique_dedupes_preserving_first_seen_order() {
        let s = scopes(&["openid", "profile", "openid", "email"]);
        assert_eq!(s.len(), 3);
        let collected: Vec<&str> = s.iter().map(Scope::as_str).collect();
        assert_eq!(collected, vec!["openid", "profile", "email"]);
    }

    #[test]
    fn scope_set_superset() {
        let granted = scopes(&["openid", "profile", "email"]);
        let requested = scopes(&["openid", "email"]);
        assert!(granted.is_superset_of(&requested));
        assert!(!requested.is_superset_of(&granted));
    }
}
