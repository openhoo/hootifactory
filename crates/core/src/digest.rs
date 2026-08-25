//! Content digests: the canonical `sha256:<64-hex>` identifier newtype and
//! content-addressable storage key layout.
//!
//! Port of `packages/core/src/digest.ts`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _DigestTrait, Sha256};

/// Prefix every canonical digest carries.
pub const SHA256_PREFIX: &str = "sha256:";

const HEX_LEN: usize = 64;
const DIGEST_LEN: usize = SHA256_PREFIX.len() + HEX_LEN;

/// Default two-level fan-out prefix for CAS blob keys.
pub const DEFAULT_BLOB_KEY_PREFIX: &str = "blobs/sha2";

fn is_lower_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Error raised when a string is not a canonical `sha256:<64-hex>` digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid digest: {digest}")]
pub struct InvalidDigestError {
    pub digest: String,
}

/// Validated canonical digest (`sha256:` + 64 lowercase hex characters).
///
/// Construct only through [`assert_digest`], [`compute_digest`], [`FromStr`],
/// or [`Deserialize`] — every path validates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(String);

impl Digest {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 64 lowercase hex characters after the prefix.
    pub fn hex(&self) -> &str {
        // Safe: constructors guarantee len == DIGEST_LEN with prefix.
        &self.0[SHA256_PREFIX.len()..]
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Digest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for Digest {
    type Err = InvalidDigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        assert_digest(s)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        assert_digest(&raw).map_err(serde::de::Error::custom)
    }
}

/// Whether `digest` is a canonical `sha256:<64-hex>` string (linear scan).
pub fn is_valid_digest(digest: &str) -> bool {
    let bytes = digest.as_bytes();
    bytes.len() == DIGEST_LEN
        && bytes[..SHA256_PREFIX.len()] == *SHA256_PREFIX.as_bytes()
        && bytes[SHA256_PREFIX.len()..].iter().copied().all(is_lower_hex_byte)
}

/// Validate a digest string and wrap it in the [`Digest`] newtype.
pub fn assert_digest(digest: &str) -> Result<Digest, InvalidDigestError> {
    if is_valid_digest(digest) {
        Ok(Digest(digest.to_owned()))
    } else {
        Err(InvalidDigestError { digest: digest.to_owned() })
    }
}

/// Compute the sha256 digest of in-memory data in canonical form.
pub fn compute_digest(bytes: &[u8]) -> Digest {
    let hash = Sha256::digest(bytes);
    Digest(format!("{SHA256_PREFIX}{}", hex::encode(hash)))
}

/// Hex portion of a digest (everything after `sha256:`).
pub fn digest_hex(digest: &Digest) -> &str {
    digest.hex()
}

/// Content-addressable storage key with two levels of fan-out to avoid hot
/// prefixes: `blobs/sha2/<aa>/<bb>/<hex>`.
pub fn blob_key(digest: &Digest) -> String {
    blob_key_with_prefix(digest, DEFAULT_BLOB_KEY_PREFIX)
}

/// [`blob_key`] with an explicit fan-out prefix.
pub fn blob_key_with_prefix(digest: &Digest, prefix: &str) -> String {
    let h = digest.hex();
    format!("{prefix}/{}/{}/{}", &h[..2], &h[2..4], h)
}

/// Staging key for in-progress uploads: `uploads/<uploadId><suffix>`.
pub fn staging_key(upload_id: &str, suffix: &str) -> String {
    format!("uploads/{upload_id}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO_DIGEST: &str =
        "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[test]
    fn computes_canonical_sha256_digests() {
        let digest = compute_digest(b"hello");

        assert_eq!(digest.as_str(), HELLO_DIGEST);
        assert_eq!(digest_hex(&digest), &HELLO_DIGEST[SHA256_PREFIX.len()..]);
        assert!(is_valid_digest(digest.as_str()));
    }

    #[test]
    fn rejects_malformed_digest_strings() {
        assert!(!is_valid_digest("sha256:ABC"));
        assert!(!is_valid_digest(
            "md5:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        ));
        match assert_digest("sha256:not-hex") {
            Err(e) => assert_eq!(e.to_string(), "invalid digest: sha256:not-hex"),
            Ok(_) => panic!("expected InvalidDigestError"),
        }
    }

    #[test]
    fn builds_stable_cas_and_staging_keys() {
        let digest = compute_digest(b"hello");

        assert_eq!(
            blob_key(&digest),
            "blobs/sha2/2c/f2/2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            blob_key_with_prefix(&digest, "custom"),
            "custom/2c/f2/2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(staging_key("upload-1", "/chunk"), "uploads/upload-1/chunk");
    }

    #[test]
    fn round_trips_through_serde_and_from_str() {
        let parsed = match HELLO_DIGEST.parse::<Digest>() {
            Ok(d) => d,
            Err(e) => panic!("valid digest literal must parse: {e}"),
        };
        assert_eq!(parsed, compute_digest(b"hello"));

        let json = serde_json::to_string(&parsed).unwrap_or_default();
        assert_eq!(json, format!("\"{HELLO_DIGEST}\""));
        let back: Digest = serde_json::from_str(&json)
            .unwrap_or_else(|e| panic!("deserialization must accept valid digests: {e}"));
        assert_eq!(back, parsed);

        assert!(serde_json::from_str::<Digest>("\"sha256:zz\"").is_err());
    }
}
