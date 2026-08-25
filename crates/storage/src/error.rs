//! Error taxonomy for the blob store.
//!
//! Parity with `packages/storage/src/s3-errors.ts`: only a genuine
//! "object does not exist" failure may surface as [`StorageError::NotFound`].
//! Auth failures (`AccessDenied`), missing buckets (`NoSuchBucket`) and
//! network faults must stay generic errors — otherwise transient or
//! misconfiguration faults silently look like data loss.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    /// Object does not exist. Mapped ONLY from `NoSuchKey` (and the SDK's
    /// synthesized 404 `NotFound` variant on `HeadObject`, which carries no
    /// body and is the wire-equivalent of `NoSuchKey` for HEAD requests).
    #[error("blob not found")]
    NotFound,
    /// Streaming upload finished but content hash differs from the caller's
    /// declared digest (TS: `InvalidDigestError` from `putStream`).
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    /// Malformed digest string (TS `InvalidDigestError`).
    #[error("invalid digest: {0}")]
    InvalidDigest(String),
    /// Required configuration is absent or malformed.
    #[error("{0}")]
    NotConfigured(String),
    /// Any other S3/backend failure: auth, network, missing bucket, …
    #[error("s3 error: {0}")]
    S3(String),
}

impl StorageError {
    /// Discrimination table mirroring `isObjectMissing` in `s3-errors.ts`
    /// plus the SDK's synthesized HEAD-404 variant.
    ///
    /// `variant_missing` covers typed variants (`GetObjectError::NoSuchKey`,
    /// `HeadObjectError::NotFound`); `code` is the service error metadata code.
    pub(crate) fn classify_missing(variant_missing: bool, code: Option<&str>) -> bool {
        variant_missing || code == Some("NoSuchKey") || code == Some("NotFound")
    }
}

pub type Result<T, E = StorageError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors packages/storage/src/s3-errors.test.ts intent: genuine absence
    // vs everything that must NOT be treated as absence.
    #[test]
    fn classifies_missing_object_codes() {
        assert!(StorageError::classify_missing(false, Some("NoSuchKey")));
        assert!(StorageError::classify_missing(true, None));
        assert!(StorageError::classify_missing(true, Some("NoSuchKey")));
    }

    #[test]
    fn auth_and_bucket_errors_stay_generic() {
        assert!(!StorageError::classify_missing(false, Some("AccessDenied")));
        assert!(!StorageError::classify_missing(false, Some("NoSuchBucket")));
        assert!(!StorageError::classify_missing(false, Some("InvalidAccessKeyId")));
        assert!(!StorageError::classify_missing(false, None));
    }
}
