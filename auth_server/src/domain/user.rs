//! End-user account: identity, username, password (raw + hashed),
//! and the user-supplied [`Credentials`] form.

use std::fmt;

use crate::domain::error::ValidationError;

/// Opaque, server-issued identifier for a user.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserId(String);

impl UserId {
    /// Wrap an externally generated identifier.
    ///
    /// # Errors
    /// [`ValidationError::Empty`] if `value` is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Human-readable login handle.
///
/// Stored case-sensitively; uniqueness is the repository's responsibility.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Username(String);

impl Username {
    /// Maximum allowed length (matches typical UX limits).
    pub const MAX_LEN: usize = 256;

    /// # Errors
    /// - [`ValidationError::Empty`] for empty input.
    /// - [`ValidationError::TooLong`] if the username exceeds [`MAX_LEN`](Self::MAX_LEN).
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        if v.len() > Self::MAX_LEN {
            return Err(ValidationError::TooLong);
        }
        Ok(Self(v))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Plaintext password supplied by a user.
///
/// `Debug` is implemented manually to redact the value, and the inner string
/// is private — callers can only borrow it via [`expose_secret`](Self::expose_secret),
/// which makes secret leaks easy to grep for.
#[derive(Clone)]
pub struct RawPassword(String);

impl RawPassword {
    /// Minimum length required at the domain layer.
    ///
    /// Adapter layers may enforce stricter policy on top.
    pub const MIN_LEN: usize = 1;

    /// # Errors
    /// [`ValidationError::Empty`] if the password is shorter than [`MIN_LEN`](Self::MIN_LEN).
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.len() < Self::MIN_LEN {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the plaintext password.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RawPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawPassword(***)")
    }
}

/// Output of a password hashing function (Argon2 / bcrypt / …).
///
/// The domain layer does not perform hashing itself — that is an
/// infrastructure concern. `HashedPassword` is the opaque value that
/// flows back into the domain (e.g. on user fetch) for comparison via
/// an injected verifier port.
#[derive(Clone, PartialEq, Eq)]
pub struct HashedPassword(String);

impl HashedPassword {
    /// Wrap a hash produced by the infrastructure layer.
    ///
    /// # Errors
    /// [`ValidationError::Empty`] if `hash` is empty.
    pub fn from_hash(hash: impl Into<String>) -> Result<Self, ValidationError> {
        let v = hash.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the encoded hash (e.g. an Argon2 PHC string).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for HashedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashedPassword(***)")
    }
}

/// Username + plaintext password as supplied by the end user.
///
/// This value object exists only on the request path: it is consumed during
/// authentication and never persisted.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: Username,
    pub password: RawPassword,
}

/// A persisted user account.
#[derive(Debug, Clone)]
pub struct User {
    id: UserId,
    username: Username,
    password_hash: HashedPassword,
}

impl User {
    #[must_use]
    pub const fn new(id: UserId, username: Username, password_hash: HashedPassword) -> Self {
        Self {
            id,
            username,
            password_hash,
        }
    }

    #[must_use]
    pub const fn id(&self) -> &UserId {
        &self.id
    }

    #[must_use]
    pub const fn username(&self) -> &Username {
        &self.username
    }

    #[must_use]
    pub const fn password_hash(&self) -> &HashedPassword {
        &self.password_hash
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn username_length_bounds() {
        assert_eq!(Username::new(""), Err(ValidationError::Empty));
        // Exactly the maximum is accepted.
        let at_max = "a".repeat(Username::MAX_LEN);
        assert!(Username::new(at_max).is_ok());
        // One past the maximum is rejected.
        let one_over = "a".repeat(Username::MAX_LEN + 1);
        assert_eq!(Username::new(one_over), Err(ValidationError::TooLong));
    }

    #[test]
    fn raw_password_debug_redacts() {
        let pw = RawPassword::new("hunter2").expect("non-empty");
        assert_eq!(format!("{pw:?}"), "RawPassword(***)");
    }

    #[test]
    fn hashed_password_debug_redacts() {
        let h = HashedPassword::from_hash("$argon2id$...").expect("non-empty");
        assert_eq!(format!("{h:?}"), "HashedPassword(***)");
    }
}
