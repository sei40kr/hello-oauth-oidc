//! `base64url` encoding without padding (RFC 4648 §5).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[must_use]
pub fn encode(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// # Errors
/// Returns [`base64::DecodeError`] if `s` is not valid base64url.
pub fn decode(s: impl AsRef<[u8]>) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(s)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_binary() {
        let data: &[u8] = &[0xab, 0xcd, 0xef, 0x00, 0xff, 0x10, 0x20];
        let encoded = encode(data);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert_eq!(decode(&encoded).unwrap(), data);
    }

    #[test]
    fn rfc7515_appendix_c_sample() {
        // The string "Hello" encodes to "SGVsbG8" without padding.
        assert_eq!(encode(b"Hello"), "SGVsbG8");
        assert_eq!(decode("SGVsbG8").unwrap(), b"Hello");
    }

    #[test]
    fn empty_input() {
        assert_eq!(encode(b""), "");
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }
}
