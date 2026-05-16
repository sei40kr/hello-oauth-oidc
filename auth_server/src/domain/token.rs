//! Tokens issued by the authorization server.
//!
//! Three distinct types — even though the on-the-wire shape is similar —
//! because the OAuth/OIDC specs treat them very differently:
//!
//! - [`AccessToken`]: used by the client to call protected resources.
//!   Modeled here as a *value object* that records the issued bearer string,
//!   the subject, audience, granted scopes, and lifetime. The authorization server signs it
//!   into a JWS for the wire, but the domain only cares about the data.
//! - [`RefreshToken`]: opaque, single-use *aggregate* with a stable identity
//!   so the [`RefreshTokenRepository`](crate::domain::repository::RefreshTokenRepository)
//!   can rotate / revoke it.
//! - [`IdToken`]: an OIDC concept distinct from the access token. Domain
//!   models the claim set; signing/serialization is an adapter concern.

use std::fmt;
use std::time::{Duration, SystemTime};

use crate::domain::authorization_code::Nonce;
use crate::domain::client::ClientId;
use crate::domain::error::ValidationError;
use crate::domain::scope::ScopeSet;
use crate::domain::user::UserId;

/// Encoded access-token string (typically a signed JWS).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AccessTokenValue(String);

impl AccessTokenValue {
    /// # Errors
    /// [`ValidationError::Empty`] for empty input.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the encoded token.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessTokenValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenValue(***)")
    }
}

/// Opaque refresh-token string.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RefreshTokenValue(String);

impl RefreshTokenValue {
    /// # Errors
    /// [`ValidationError::Empty`] for empty input.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the opaque token.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RefreshTokenValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshTokenValue(***)")
    }
}

/// Encoded id-token JWS.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdTokenValue(String);

impl IdTokenValue {
    /// # Errors
    /// [`ValidationError::Empty`] for empty input.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(v))
    }

    /// Borrow the encoded JWS.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IdTokenValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdTokenValue(***)")
    }
}

/// Issued access token.
#[derive(Debug, Clone)]
pub struct AccessToken {
    value: AccessTokenValue,
    client_id: ClientId,
    user_id: UserId,
    scopes: ScopeSet,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl AccessToken {
    #[must_use]
    pub fn issue(
        value: AccessTokenValue,
        client_id: ClientId,
        user_id: UserId,
        scopes: ScopeSet,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at
            .checked_add(ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            value,
            client_id,
            user_id,
            scopes,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn value(&self) -> &AccessTokenValue {
        &self.value
    }

    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    #[must_use]
    pub const fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub const fn scopes(&self) -> &ScopeSet {
        &self.scopes
    }

    #[must_use]
    pub const fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }
}

/// Persistent refresh token bound to a `(client, user, scopes)` triple.
#[derive(Debug, Clone)]
pub struct RefreshToken {
    value: RefreshTokenValue,
    client_id: ClientId,
    user_id: UserId,
    scopes: ScopeSet,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl RefreshToken {
    #[must_use]
    pub fn issue(
        value: RefreshTokenValue,
        client_id: ClientId,
        user_id: UserId,
        scopes: ScopeSet,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at
            .checked_add(ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            value,
            client_id,
            user_id,
            scopes,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn value(&self) -> &RefreshTokenValue {
        &self.value
    }

    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    #[must_use]
    pub const fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub const fn scopes(&self) -> &ScopeSet {
        &self.scopes
    }

    #[must_use]
    pub const fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }
}

/// Issued OIDC ID token.
///
/// `nonce` is carried through from the original authorization request when
/// present (OIDC Core §3.1.2.1) so clients can defend against replay.
#[derive(Debug, Clone)]
pub struct IdToken {
    value: IdTokenValue,
    client_id: ClientId,
    user_id: UserId,
    nonce: Option<Nonce>,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl IdToken {
    #[must_use]
    pub fn issue(
        value: IdTokenValue,
        client_id: ClientId,
        user_id: UserId,
        nonce: Option<Nonce>,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at
            .checked_add(ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            value,
            client_id,
            user_id,
            nonce,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn value(&self) -> &IdTokenValue {
        &self.value
    }

    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    #[must_use]
    pub const fn user_id(&self) -> &UserId {
        &self.user_id
    }

    #[must_use]
    pub const fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    #[must_use]
    pub const fn issued_at(&self) -> SystemTime {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn access_token_value_debug_redacts() {
        let v = AccessTokenValue::new("eyJ...").expect("non-empty");
        assert_eq!(format!("{v:?}"), "AccessTokenValue(***)");
    }

    #[test]
    fn access_token_expires_at_exactly_expires_at() {
        let token = AccessToken::issue(
            AccessTokenValue::new("at").expect("non-empty"),
            ClientId::new("c").expect("non-empty"),
            UserId::new("u").expect("non-empty"),
            ScopeSet::new(),
            SystemTime::UNIX_EPOCH,
            Duration::from_secs(5),
        );
        let exp = token.expires_at();
        // Just before expiry: still valid.
        assert!(!token.is_expired(exp - Duration::from_nanos(1)));
        // Exactly at expiry: expired (confirms `>=`, not `>`).
        assert!(token.is_expired(exp));
        // After expiry.
        assert!(token.is_expired(exp + Duration::from_nanos(1)));
    }
}
