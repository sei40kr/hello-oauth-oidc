//! `authorization_code` grant artefact.
//!
//! Spec: RFC 6749 §1.3.1 / §4.1.2.
//!
//! An [`AuthorizationCode`] **cannot** be built without being bound to
//! its issuing client, the exact `redirect_uri` used in the request,
//! and the end-user. The code value itself is wrapped in
//! [`AuthorizationCodeValue`], a distinct newtype that does not
//! interconvert with other token strings.
//!
//! PKCE (RFC 7636) and OIDC `nonce` will be added back alongside the
//! rest of those features in their own follow-up issues.

use std::time::{Duration, SystemTime};

use crate::domain::client::{ClientId, RedirectUri};
use crate::domain::error::ValidationError;
use crate::domain::scope::ScopeSet;
use crate::domain::user::UserId;

/// Opaque, single-use authorization code string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorizationCodeValue(String);

impl AuthorizationCodeValue {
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

/// Aggregate root for the `authorization_code` grant.
///
/// Construct via [`AuthorizationCode::issue`] — the only constructor —
/// which forces the caller to provide every required binding. There is
/// no `Default`, no `pub` fields, and no setters: once issued, the
/// code is immutable.
#[derive(Debug, Clone)]
pub struct AuthorizationCode {
    code: AuthorizationCodeValue,
    client_id: ClientId,
    user_id: UserId,
    redirect_uri: RedirectUri,
    scopes: ScopeSet,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl AuthorizationCode {
    /// Issue a new authorization code.
    ///
    /// `ttl` SHOULD be short — RFC 6749 §4.1.2 recommends 10 minutes max.
    #[must_use]
    pub fn issue(
        code: AuthorizationCodeValue,
        client_id: ClientId,
        user_id: UserId,
        redirect_uri: RedirectUri,
        scopes: ScopeSet,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at.checked_add(ttl).unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            code,
            client_id,
            user_id,
            redirect_uri,
            scopes,
            issued_at,
            expires_at,
        }
    }

    #[must_use]
    pub const fn code(&self) -> &AuthorizationCodeValue {
        &self.code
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
    pub const fn redirect_uri(&self) -> &RedirectUri {
        &self.redirect_uri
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

    /// `true` if `now >= expires_at`.
    #[must_use]
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample() -> AuthorizationCode {
        use crate::domain::scope::Scope;
        let scopes = ScopeSet::collect_unique([Scope::new("openid").expect("valid")]);
        AuthorizationCode::issue(
            AuthorizationCodeValue::new("abc").expect("non-empty"),
            ClientId::new("client").expect("non-empty"),
            UserId::new("user").expect("non-empty"),
            RedirectUri::new("https://app.example/cb").expect("valid"),
            scopes,
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(1),
        )
    }

    #[test]
    fn code_expires_at_exactly_expires_at() {
        let code = sample();
        let exp = code.expires_at();
        // Just before expiry: still valid.
        assert!(!code.is_expired(exp - Duration::from_nanos(1)));
        // Exactly at expiry: expired (confirms `>=`, not `>`).
        assert!(code.is_expired(exp));
        // After expiry.
        assert!(code.is_expired(exp + Duration::from_nanos(1)));
    }

    #[test]
    fn issuing_records_all_bindings() {
        let code = sample();
        assert_eq!(code.client_id().as_str(), "client");
        assert_eq!(code.user_id().as_str(), "user");
        assert_eq!(code.redirect_uri().as_str(), "https://app.example/cb");
    }
}
