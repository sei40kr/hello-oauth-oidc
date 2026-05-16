//! `authorization_code` grant artefact.
//!
//! Spec: RFC 6749 §1.3.1 / §4.1.2 and RFC 7636 (PKCE).
//!
//! Two invariants are enforced by construction:
//!
//! 1. An [`AuthorizationCode`] **cannot** be built without being bound to
//!    its issuing client, the exact `redirect_uri` used in the request, the
//!    end-user, and a [`PkceChallenge`]. `PkceChallenge` is a required field
//!    rather than `Option<…>` — public clients without PKCE are a
//!    known-exploitable downgrade and the type system rules them out.
//! 2. The code value itself is wrapped in [`AuthorizationCodeValue`], a
//!    distinct newtype that does not interconvert with other token strings.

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

/// OIDC `nonce` (Core 1.0 §3.1.2.1) — relayed verbatim from the auth
/// request into the eventual `id_token`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nonce(String);

impl Nonce {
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

/// PKCE `code_challenge_method` (RFC 7636 §4.3).
///
/// `Plain` is included for completeness but should be rejected at the
/// application layer for any client capable of SHA-256 (i.e. all of them).
///
/// Conversion to/from the wire string (`"S256"` / `"plain"`) belongs to
/// the presentation layer — the domain only sees the enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeChallengeMethod {
    S256,
    Plain,
}

/// PKCE `code_challenge` plus its method.
///
/// Both fields are required and validated at construction; the value is
/// stored opaquely and is compared by the application layer against a
/// derived challenge from the redeemer's `code_verifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    value: String,
    method: CodeChallengeMethod,
}

impl PkceChallenge {
    /// RFC 7636 §4.2: `code_challenge` length 43..=128 (the S256 output is
    /// always 43 chars; we accept the same range for `plain` for parity).
    pub const MIN_LEN: usize = 43;
    pub const MAX_LEN: usize = 128;

    /// # Errors
    /// - [`ValidationError::Empty`] if `value` is empty.
    /// - [`ValidationError::TooShort`] if `value.len() < MIN_LEN`.
    /// - [`ValidationError::TooLong`] if `value.len() > MAX_LEN`.
    pub fn new(
        value: impl Into<String>,
        method: CodeChallengeMethod,
    ) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::Empty);
        }
        if v.len() < Self::MIN_LEN {
            return Err(ValidationError::TooShort);
        }
        if v.len() > Self::MAX_LEN {
            return Err(ValidationError::TooLong);
        }
        Ok(Self { value: v, method })
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub const fn method(&self) -> CodeChallengeMethod {
        self.method
    }
}

/// Aggregate root for the `authorization_code` grant.
///
/// Construct via [`AuthorizationCode::issue`] — the only constructor — which
/// forces the caller to provide every required binding. There is no
/// `Default`, no `pub` fields, and no setters: once issued, the code is
/// immutable.
#[derive(Debug, Clone)]
pub struct AuthorizationCode {
    code: AuthorizationCodeValue,
    client_id: ClientId,
    user_id: UserId,
    redirect_uri: RedirectUri,
    scopes: ScopeSet,
    pkce: PkceChallenge,
    nonce: Option<Nonce>,
    issued_at: SystemTime,
    expires_at: SystemTime,
}

impl AuthorizationCode {
    /// Issue a new authorization code.
    ///
    /// `ttl` SHOULD be short — RFC 6749 §4.1.2 recommends 10 minutes max.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        code: AuthorizationCodeValue,
        client_id: ClientId,
        user_id: UserId,
        redirect_uri: RedirectUri,
        scopes: ScopeSet,
        pkce: PkceChallenge,
        nonce: Option<Nonce>,
        issued_at: SystemTime,
        ttl: Duration,
    ) -> Self {
        let expires_at = issued_at
            .checked_add(ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Self {
            code,
            client_id,
            user_id,
            redirect_uri,
            scopes,
            pkce,
            nonce,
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
    pub const fn pkce(&self) -> &PkceChallenge {
        &self.pkce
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
        let scopes =
            ScopeSet::collect_unique([Scope::new("openid").expect("valid")]);
        AuthorizationCode::issue(
            AuthorizationCodeValue::new("abc").expect("non-empty"),
            ClientId::new("client").expect("non-empty"),
            UserId::new("user").expect("non-empty"),
            RedirectUri::new("https://app.example/cb").expect("valid"),
            scopes,
            PkceChallenge::new("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod::S256)
                .expect("valid"),
            None,
            SystemTime::UNIX_EPOCH,
            Duration::from_mins(1),
        )
    }

    #[test]
    fn pkce_challenge_length_bounds() {
        let s256 = CodeChallengeMethod::S256;
        assert_eq!(PkceChallenge::new("", s256), Err(ValidationError::Empty));
        // Just below the minimum.
        let one_short = "x".repeat(PkceChallenge::MIN_LEN - 1);
        assert_eq!(
            PkceChallenge::new(one_short, s256),
            Err(ValidationError::TooShort)
        );
        // Exactly the minimum is accepted.
        let at_min = "x".repeat(PkceChallenge::MIN_LEN);
        assert!(PkceChallenge::new(at_min, s256).is_ok());
        // Exactly the maximum is accepted.
        let at_max = "x".repeat(PkceChallenge::MAX_LEN);
        assert!(PkceChallenge::new(at_max, s256).is_ok());
        // One past the maximum is rejected.
        let one_over = "x".repeat(PkceChallenge::MAX_LEN + 1);
        assert_eq!(
            PkceChallenge::new(one_over, s256),
            Err(ValidationError::TooLong)
        );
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
        // The point of this test is purely to demonstrate that the only
        // way to build an `AuthorizationCode` is through `issue`, which
        // requires every binding upfront — this is a typesystem invariant
        // check that we don't lose accidentally to a future refactor.
        let code = sample();
        assert_eq!(code.client_id().as_str(), "client");
        assert_eq!(code.user_id().as_str(), "user");
        assert_eq!(code.redirect_uri().as_str(), "https://app.example/cb");
        assert_eq!(code.pkce().method(), CodeChallengeMethod::S256);
    }
}
