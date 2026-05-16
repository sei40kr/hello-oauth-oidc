//! CSPRNG-backed random token generators.
//!
//! All generators draw from [`rand::rngs::OsRng`] (the OS CSPRNG) and emit
//! base64url-encoded strings without padding so they are safe in URLs, headers,
//! and JSON without further escaping.

use rand::RngCore;
use rand::rngs::OsRng;

use crate::base64url;

/// Default entropy budget (in bytes) for generated tokens.
///
/// 32 bytes = 256 bits = 43 base64url characters. Plenty for `state`, `nonce`,
/// and one-time codes.
pub const DEFAULT_TOKEN_BYTES: usize = 32;

/// Generate a base64url-encoded random token containing `bytes` bytes of entropy.
#[must_use]
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    base64url::encode(&buf)
}

/// Generate an OAuth `state` value (RFC 6749 §10.12 — CSRF mitigation).
#[must_use]
pub fn state() -> String {
    random_token(DEFAULT_TOKEN_BYTES)
}

/// Generate an OIDC `nonce` value (OIDC Core 1.0 §15.5.2 — replay mitigation).
#[must_use]
pub fn nonce() -> String {
    random_token(DEFAULT_TOKEN_BYTES)
}

/// Generate a one-time authorization code (RFC 6749 §4.1.2).
#[must_use]
pub fn authorization_code() -> String {
    random_token(DEFAULT_TOKEN_BYTES)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::base64url;

    #[test]
    fn default_token_length() {
        // 32 bytes -> 43 base64url characters (no padding).
        assert_eq!(state().len(), 43);
        assert_eq!(nonce().len(), 43);
        assert_eq!(authorization_code().len(), 43);
    }

    #[test]
    fn tokens_are_decodable_and_have_expected_entropy() {
        let token = random_token(DEFAULT_TOKEN_BYTES);
        let decoded = base64url::decode(&token).unwrap();
        assert_eq!(decoded.len(), DEFAULT_TOKEN_BYTES);
    }

    #[test]
    fn successive_tokens_differ() {
        // Probabilistic but with 256-bit entropy the chance of collision is
        // negligible — a false failure here would be a real CSPRNG bug.
        assert_ne!(state(), state());
        assert_ne!(nonce(), nonce());
        assert_ne!(authorization_code(), authorization_code());
    }
}
