//! Minimal RS256 JWS / JWT sign and verify.
//!
//! Implements just enough of RFC 7515 (JWS Compact Serialization) and RFC 7519
//! (JWT registered claims) to support the OAuth/OIDC flows in this project.
//! No `alg` other than `RS256` is accepted — both signing and verifying reject
//! anything else, which inherently blocks the `alg: "none"` downgrade attack.

use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::base64url;

/// The only `alg` value this crate signs or verifies.
pub const ALG_RS256: &str = "RS256";

/// JWS Protected Header (RFC 7515 §4) — fields used by this project only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub alg: String,
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl Header {
    /// Build an RS256 JWT header, optionally tagged with a `kid`.
    #[must_use]
    pub fn rs256(kid: Option<String>) -> Self {
        Self {
            alg: ALG_RS256.to_owned(),
            typ: "JWT".to_owned(),
            kid,
        }
    }
}

/// Standard JWT registered claims (RFC 7519 §4.1).
///
/// All fields are optional so callers can populate only what they need. For
/// richer payloads, callers can define their own claim struct and pass it to
/// [`sign`] / [`verify`] — both are generic over any `serde` type.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Claims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    #[error("serde_json: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("base64url: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("rsa: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("malformed token: expected three '.'-separated segments")]
    Malformed,
    #[error("unsupported alg: {0}")]
    UnsupportedAlg(String),
    #[error("invalid signature")]
    InvalidSignature,
}

/// Sign a JWT in compact JWS form (`<base64url(header)>.<base64url(payload)>.<base64url(sig)>`).
///
/// Rejects headers whose `alg` is not `RS256` — this crate intentionally
/// supports only one algorithm.
///
/// # Errors
/// - [`JwtError::UnsupportedAlg`] if `header.alg != "RS256"`.
/// - [`JwtError::Serde`] if the header or payload cannot be serialized.
/// - [`JwtError::Rsa`] if the signing operation fails.
pub fn sign<T: Serialize>(
    header: &Header,
    payload: &T,
    key: &RsaPrivateKey,
) -> Result<String, JwtError> {
    if header.alg != ALG_RS256 {
        return Err(JwtError::UnsupportedAlg(header.alg.clone()));
    }
    let header_b64 = base64url::encode(serde_json::to_vec(header)?);
    let payload_b64 = base64url::encode(serde_json::to_vec(payload)?);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let digest = Sha256::digest(signing_input.as_bytes());
    let signature = key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)?;
    Ok(format!("{signing_input}.{}", base64url::encode(signature)))
}

/// Verify an RS256-signed JWT and decode the payload as `T`.
///
/// Returns the parsed header alongside the payload so callers can inspect
/// `kid` to choose a key. The header's `alg` is checked against `RS256`
/// before signature verification (defense against `alg: "none"` and
/// algorithm confusion).
///
/// # Errors
/// - [`JwtError::Malformed`] if the token does not have three segments.
/// - [`JwtError::Base64`] if any segment fails base64url decoding.
/// - [`JwtError::Serde`] if header or payload JSON is invalid.
/// - [`JwtError::UnsupportedAlg`] if `alg != "RS256"`.
/// - [`JwtError::InvalidSignature`] if the signature does not verify.
pub fn verify<T: for<'de> Deserialize<'de>>(
    token: &str,
    key: &RsaPublicKey,
) -> Result<(Header, T), JwtError> {
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let payload_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let sig_b64 = parts.next().ok_or(JwtError::Malformed)?;
    if parts.next().is_some() {
        return Err(JwtError::Malformed);
    }

    let header: Header = serde_json::from_slice(&base64url::decode(header_b64)?)?;
    if header.alg != ALG_RS256 {
        return Err(JwtError::UnsupportedAlg(header.alg));
    }

    let signature = base64url::decode(sig_b64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let digest = Sha256::digest(signing_input.as_bytes());
    key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &signature)
        .map_err(|_| JwtError::InvalidSignature)?;

    let payload: T = serde_json::from_slice(&base64url::decode(payload_b64)?)?;
    Ok((header, payload))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keys;

    fn test_keypair() -> (RsaPrivateKey, RsaPublicKey) {
        let private = keys::generate(1024).unwrap();
        let public = private.to_public_key();
        (private, public)
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let (sk, pk) = test_keypair();
        let header = Header::rs256(Some("key-1".to_owned()));
        let claims = Claims {
            iss: Some("https://idp.example".to_owned()),
            sub: Some("user-42".to_owned()),
            aud: Some("client-abc".to_owned()),
            exp: Some(9_999_999_999),
            iat: Some(1_700_000_000),
            ..Claims::default()
        };

        let token = sign(&header, &claims, &sk).unwrap();
        assert_eq!(token.split('.').count(), 3);

        let (h, c): (Header, Claims) = verify(&token, &pk).unwrap();
        assert_eq!(h.alg, "RS256");
        assert_eq!(h.kid.as_deref(), Some("key-1"));
        assert_eq!(c.sub.as_deref(), Some("user-42"));
        assert_eq!(c.exp, Some(9_999_999_999));
    }

    #[test]
    fn rejects_tampered_payload() {
        let (sk, pk) = test_keypair();
        let token = sign(&Header::rs256(None), &Claims::default(), &sk).unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        let evil_payload = base64url::encode(br#"{"sub":"attacker"}"#);
        parts[1] = &evil_payload;
        let tampered = parts.join(".");

        let result: Result<(Header, Claims), _> = verify(&tampered, &pk);
        assert!(matches!(result, Err(JwtError::InvalidSignature)));
    }

    #[test]
    fn rejects_alg_none_in_header() {
        let header = Header {
            alg: "none".to_owned(),
            typ: "JWT".to_owned(),
            kid: None,
        };
        let (sk, _) = test_keypair();
        let result = sign(&header, &Claims::default(), &sk);
        assert!(matches!(result, Err(JwtError::UnsupportedAlg(a)) if a == "none"));
    }

    #[test]
    fn rejects_malformed_token() {
        let (_, pk) = test_keypair();
        let result: Result<(Header, Claims), _> = verify("not.a.jwt.token", &pk);
        assert!(matches!(result, Err(JwtError::Malformed)));

        let result: Result<(Header, Claims), _> = verify("only.two", &pk);
        assert!(matches!(result, Err(JwtError::Malformed)));
    }

    #[test]
    fn rejects_alg_mismatch_on_verify() {
        let (sk, pk) = test_keypair();
        // Manually forge a token with alg=HS256 in the header but otherwise valid encoding.
        let evil_header = base64url::encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = base64url::encode(serde_json::to_vec(&Claims::default()).unwrap());
        let signing_input = format!("{evil_header}.{payload}");
        let digest = Sha256::digest(signing_input.as_bytes());
        let sig = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).unwrap();
        let token = format!("{signing_input}.{}", base64url::encode(sig));

        let result: Result<(Header, Claims), _> = verify(&token, &pk);
        assert!(matches!(result, Err(JwtError::UnsupportedAlg(a)) if a == "HS256"));
    }
}
