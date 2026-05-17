//! Cryptographic / credential adapters for the Use Cases ring.
//!
//! Only the password verifier lives here today. JWT signing and JWK
//! exposure will arrive with `/token` and `/jwks` in later issues.

pub mod password;

pub use password::PlaintextPasswordVerifier;
