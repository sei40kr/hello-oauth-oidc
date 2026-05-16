//! RSA keypair handling: generation and PEM (PKCS#8 / SPKI) load/save.

use rand::rngs::OsRng;
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
pub use rsa::{RsaPrivateKey, RsaPublicKey};

/// Errors produced by RSA keypair generation, loading, and serialization.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("rsa: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("pkcs#8: {0}")]
    Pkcs8(#[from] rsa::pkcs8::Error),
    #[error("spki: {0}")]
    Spki(#[from] rsa::pkcs8::spki::Error),
}

/// Recommended modulus size for new keys.
pub const DEFAULT_BITS: usize = 2048;

/// Generate a fresh RSA private key with `bits`-bit modulus.
///
/// # Errors
/// Returns [`KeyError::Rsa`] if `bits` is too small or key generation fails.
pub fn generate(bits: usize) -> Result<RsaPrivateKey, KeyError> {
    let mut rng = OsRng;
    Ok(RsaPrivateKey::new(&mut rng, bits)?)
}

/// Parse a PKCS#8 PEM-encoded RSA private key.
///
/// # Errors
/// Returns [`KeyError::Pkcs8`] if the PEM is malformed or not a PKCS#8 RSA key.
pub fn load_private_pem(pem: &str) -> Result<RsaPrivateKey, KeyError> {
    Ok(RsaPrivateKey::from_pkcs8_pem(pem)?)
}

/// Parse a `SubjectPublicKeyInfo` PEM-encoded RSA public key.
///
/// # Errors
/// Returns [`KeyError::Spki`] if the PEM is malformed or not an SPKI RSA key.
pub fn load_public_pem(pem: &str) -> Result<RsaPublicKey, KeyError> {
    Ok(RsaPublicKey::from_public_key_pem(pem)?)
}

/// Serialize an RSA private key to PKCS#8 PEM (LF line endings).
///
/// # Errors
/// Returns [`KeyError::Pkcs8`] if encoding fails.
pub fn export_private_pem(key: &RsaPrivateKey) -> Result<String, KeyError> {
    Ok(key.to_pkcs8_pem(LineEnding::LF)?.to_string())
}

/// Serialize an RSA public key to `SubjectPublicKeyInfo` PEM (LF line endings).
///
/// # Errors
/// Returns [`KeyError::Spki`] if encoding fails.
pub fn export_public_pem(key: &RsaPublicKey) -> Result<String, KeyError> {
    Ok(key.to_public_key_pem(LineEnding::LF)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    // Smaller keys keep the test suite fast — these are NOT for production.
    const TEST_BITS: usize = 1024;

    #[test]
    fn generate_produces_usable_key() {
        let key = generate(TEST_BITS).unwrap();
        assert_eq!(key.size() * 8, TEST_BITS);
    }

    #[test]
    fn roundtrip_private_pem() {
        let key = generate(TEST_BITS).unwrap();
        let pem = export_private_pem(&key).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let parsed = load_private_pem(&pem).unwrap();
        assert_eq!(parsed.to_public_key(), key.to_public_key());
    }

    #[test]
    fn roundtrip_public_pem() {
        let key = generate(TEST_BITS).unwrap();
        let pub_pem = export_public_pem(&key.to_public_key()).unwrap();
        assert!(pub_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        let parsed = load_public_pem(&pub_pem).unwrap();
        assert_eq!(parsed, key.to_public_key());
    }
}
