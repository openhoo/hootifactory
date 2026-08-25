//! Shared crypto primitives for opaque-secret hashing and generation.
//! Port of `packages/auth/src/secret.ts`: SHA-256-hex digest, base64url
//! encoding, and the high-entropy random-secret recipe shared by tokens,
//! sessions, and email tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_08::RngCore as _;
use sha2::{Digest, Sha256};
use uuid::Uuid;
/// `sha256hex(input)` — 64-char lowercase hex digest.
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// `base64url(bytes)` without padding (matching Node's `base64url` encoding).
fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generate a high-entropy opaque secret string, optionally prefixed.
///
/// 32 random bytes encode to 43 unpadded base64url characters.
pub fn random_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    // rand 0.9 exposes OS randomness through fallible `TryRngCore`; the
    // vendored rand 0.8 keeps the infallible `fill_bytes` used by this port.
    rand_08::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", b64url(&bytes))
}

/// Short random identifier (used by OIDC username uniquing fallbacks).
pub fn random_uuid_short(len: usize) -> String {
    Uuid::new_v4().simple().to_string()[..len.min(32)].to_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_returns_stable_64_char_lowercase_hex() {
        let digest = sha256_hex("hootifactory");
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(sha256_hex("hootifactory"), digest);
        assert_ne!(sha256_hex("different"), digest);
        // Known vector.
        assert_eq!(
            sha256_hex("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn random_secret_is_43_char_base64url_without_prefix() {
        let secret = random_secret("");
        assert!(secret.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
        assert_eq!(secret.len(), 43); // 32 random bytes -> 43 base64url chars
        assert_ne!(random_secret(""), secret);
    }

    #[test]
    fn random_secret_prepends_the_supplied_prefix() {
        let secret = random_secret("hoot_");
        assert!(secret.starts_with("hoot_"));
        let tail = &secret["hoot_".len()..];
        assert_eq!(tail.len(), 43);
        assert!(tail.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    }
}
