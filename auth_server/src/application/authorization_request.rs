//! Typed `/authorize` request.
//!
//! Every field has been parsed into a domain value object at the
//! presentation boundary, and the client / redirect URI pair has been
//! verified by [`super::resolve_authorization_client`]. The Use Cases
//! ring sees only this fully-typed form — OAuth wire parsing
//! (string → enum, space-split) is the HTTP layer's job.
//!
//! PKCE (`code_challenge*`) and OIDC `nonce` are deferred to their own
//! follow-up issues; this struct is the bare RFC 6749 §4.1.1 surface.

use crate::domain::client::{ClientId, RedirectUri};
use crate::domain::scope::ScopeSet;

#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub scopes: ScopeSet,
    pub state: Option<String>,
}
