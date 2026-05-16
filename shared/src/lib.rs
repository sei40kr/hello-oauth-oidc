//! Shared low-level cryptographic primitives for the OAuth/OIDC learning project.
//!
//! Per `CLAUDE.md` the protocol layer (OAuth/OIDC, JWS/JWT, PKCE) must be
//! implemented by hand, but the underlying cryptographic primitives may use
//! crates like [`rsa`], [`sha2`], [`base64`], and [`rand`]. This crate is the
//! thin reusable layer over those primitives.
//!
//! # Why a `shared` crate (not duplication)
//!
//! `CLAUDE.md` explicitly forbids sharing domain types between the three
//! servers (`auth_server`, `resource_server`, `client`) — they must marshal
//! through strings at the HTTP/JWT boundary to mirror real deployments. That
//! rule applies to *domain* types, not to algorithmic primitives. Duplicating
//! RS256 sign/verify in three places would create a real risk of signer and
//! verifier drifting apart (different padding, different OID, different
//! base64url variant), which is the exact class of bug we want to avoid.
//! Putting the primitives in one crate keeps a single source of truth without
//! crossing the domain-layer boundary.

pub mod base64url;
pub mod jwt;
pub mod keys;
pub mod pkce;
pub mod tokens;
