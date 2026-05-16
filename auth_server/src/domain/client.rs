//! Registered OAuth client.
//!
//! A [`Client`] is an aggregate: it carries the allow-lists the spec
//! requires the authorization server to enforce (`redirect_uri`s, `scope`s)
//! and the optional shared secret used by `client_secret_basic` /
//! `client_secret_post` authentication.

use std::fmt;

use crate::domain::error::ValidationError;
use crate::domain::scope::ScopeSet;

/// Public client identifier (RFC 6749 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientId(String);

impl ClientId {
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

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Shared client secret for confidential clients.
///
/// Stored only as a hashed value at rest; compared via an injected
/// password-style verifier port at runtime.
#[derive(Clone, PartialEq, Eq)]
pub struct HashedClientSecret(String);

impl HashedClientSecret {
    /// # Errors
    /// [`ValidationError::Empty`] if `hash` is empty.
    pub fn from_hash(hash: impl Into<String>) -> Result<Self, ValidationError> {
        let v = hash.into();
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

impl fmt::Debug for HashedClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashedClientSecret(***)")
    }
}

/// A single allow-listed redirect URI.
///
/// Validation is intentionally conservative — we require an absolute URI
/// (`scheme://...`) and forbid fragments per RFC 6749 §3.1.2. Per-scheme
/// rules (e.g. requiring HTTPS in production) are an application-level
/// policy concern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RedirectUri(String);

impl RedirectUri {
    /// # Errors
    /// [`ValidationError::InvalidRedirectUri`] if `value` is empty, lacks a
    /// scheme, or contains a fragment.
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let v = value.into();
        if v.is_empty() {
            return Err(ValidationError::InvalidRedirectUri);
        }
        // Must contain "://" with at least one byte of scheme before it.
        let Some(scheme_end) = v.find("://") else {
            return Err(ValidationError::InvalidRedirectUri);
        };
        if scheme_end == 0 {
            return Err(ValidationError::InvalidRedirectUri);
        }
        // RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
        let scheme = &v[..scheme_end];
        let mut chars = scheme.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
        let rest_ok = chars.all(|c| {
            c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.'
        });
        if !first_ok || !rest_ok {
            return Err(ValidationError::InvalidRedirectUri);
        }
        // RFC 6749 §3.1.2: the redirection endpoint URI MUST NOT include a fragment.
        if v.contains('#') {
            return Err(ValidationError::InvalidRedirectUri);
        }
        Ok(Self(v))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Non-empty allow-list of redirect URIs registered for a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectUris(Vec<RedirectUri>);

impl RedirectUris {
    /// # Errors
    /// [`ValidationError::Empty`] if `uris` is empty — a registered client
    /// must have at least one redirect URI.
    pub fn new(uris: Vec<RedirectUri>) -> Result<Self, ValidationError> {
        if uris.is_empty() {
            return Err(ValidationError::Empty);
        }
        Ok(Self(uris))
    }

    /// Exact-string match against the registered allow-list, per
    /// RFC 6749 §3.1.2.3 / RFC 6819 §4.1.5 (no normalization, no prefix matching).
    #[must_use]
    pub fn allows(&self, candidate: &RedirectUri) -> bool {
        self.0.iter().any(|u| u == candidate)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, RedirectUri> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a RedirectUris {
    type Item = &'a RedirectUri;
    type IntoIter = std::slice::Iter<'a, RedirectUri>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// `confidential` clients authenticate to the token endpoint; `public`
/// clients (e.g. SPA, native) do not. The distinction is RFC 6749 §2.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Confidential,
    Public,
}

/// Registered OAuth client.
#[derive(Debug, Clone)]
pub struct Client {
    id: ClientId,
    kind: ClientKind,
    secret_hash: Option<HashedClientSecret>,
    redirect_uris: RedirectUris,
    allowed_scopes: ScopeSet,
}

impl Client {
    /// Construct a confidential client (must provide a secret hash).
    #[must_use]
    pub const fn confidential(
        id: ClientId,
        secret_hash: HashedClientSecret,
        redirect_uris: RedirectUris,
        allowed_scopes: ScopeSet,
    ) -> Self {
        Self {
            id,
            kind: ClientKind::Confidential,
            secret_hash: Some(secret_hash),
            redirect_uris,
            allowed_scopes,
        }
    }

    /// Construct a public client (no secret — relies on PKCE).
    #[must_use]
    pub const fn public(
        id: ClientId,
        redirect_uris: RedirectUris,
        allowed_scopes: ScopeSet,
    ) -> Self {
        Self {
            id,
            kind: ClientKind::Public,
            secret_hash: None,
            redirect_uris,
            allowed_scopes,
        }
    }

    #[must_use]
    pub const fn id(&self) -> &ClientId {
        &self.id
    }

    #[must_use]
    pub const fn kind(&self) -> ClientKind {
        self.kind
    }

    #[must_use]
    pub const fn secret_hash(&self) -> Option<&HashedClientSecret> {
        self.secret_hash.as_ref()
    }

    #[must_use]
    pub const fn redirect_uris(&self) -> &RedirectUris {
        &self.redirect_uris
    }

    #[must_use]
    pub const fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    /// Convenience: is `requested` fully covered by the client's allow-list?
    #[must_use]
    pub fn allows_scopes(&self, requested: &ScopeSet) -> bool {
        self.allowed_scopes.is_superset_of(requested)
    }

    /// Convenience: is `uri` exactly one of the registered redirect URIs?
    #[must_use]
    pub fn allows_redirect_uri(&self, uri: &RedirectUri) -> bool {
        self.redirect_uris.allows(uri)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_rejects_relative_and_fragmented() {
        assert!(matches!(
            RedirectUri::new("/callback"),
            Err(ValidationError::InvalidRedirectUri)
        ));
        assert!(matches!(
            RedirectUri::new("https://app.example/cb#x"),
            Err(ValidationError::InvalidRedirectUri)
        ));
        assert!(matches!(
            RedirectUri::new("://no-scheme"),
            Err(ValidationError::InvalidRedirectUri)
        ));
        assert!(matches!(
            RedirectUri::new("1bad://x"),
            Err(ValidationError::InvalidRedirectUri)
        ));
    }

    #[test]
    fn redirect_uri_accepts_https_and_custom_schemes() {
        assert!(RedirectUri::new("https://app.example/cb").is_ok());
        assert!(RedirectUri::new("com.example.app:/cb").is_err()); // missing //
        assert!(RedirectUri::new("com.example.app://cb").is_ok());
    }

    #[test]
    fn redirect_uris_allows_exact_match_only() {
        let uris = RedirectUris::new(vec![
            RedirectUri::new("https://app.example/cb").expect("valid"),
        ])
        .expect("non-empty");
        assert!(uris.allows(&RedirectUri::new("https://app.example/cb").expect("valid")));
        assert!(!uris.allows(&RedirectUri::new("https://app.example/cb/").expect("valid")));
    }

    #[test]
    fn client_scope_gating() {
        use crate::domain::scope::Scope;
        let scopes = |tokens: &[&str]| {
            ScopeSet::collect_unique(tokens.iter().map(|t| Scope::new(*t).expect("valid")))
        };
        let client = Client::public(
            ClientId::new("c1").expect("valid"),
            RedirectUris::new(vec![
                RedirectUri::new("https://app.example/cb").expect("valid"),
            ])
            .expect("non-empty"),
            scopes(&["openid", "profile"]),
        );
        assert!(client.allows_scopes(&scopes(&["openid"])));
        assert!(!client.allows_scopes(&scopes(&["openid", "email"])));
    }

    #[test]
    fn hashed_client_secret_redacts_debug() {
        let h = HashedClientSecret::from_hash("$argon2id$...").expect("non-empty");
        assert_eq!(format!("{h:?}"), "HashedClientSecret(***)");
    }
}
