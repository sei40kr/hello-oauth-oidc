//! OAuth 2.0 / OIDC wire-format error codes (RFC 6749 §4.1.2.1,
//! OIDC Core 1.0 §3.1.2.6).
//!
//! These live in the HTTP layer because they are the protocol's *wire*
//! vocabulary — the Use Cases ring fails with domain-shaped errors
//! (e.g. `ScopeNotAllowed`, `RedirectUriNotRegistered`), and the
//! presentation layer is what decides which OAuth code to emit.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeErrorCode {
    UnsupportedResponseType,
    InvalidScope,
    AccessDenied,
}

impl AuthorizeErrorCode {
    /// RFC 6749 §4.1.2.1 wire form.
    #[must_use]
    pub const fn as_wire(self) -> &'static str {
        match self {
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
        }
    }
}
