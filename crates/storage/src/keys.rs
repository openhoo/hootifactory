//! Canonical storage keys.
//!
//! The CAS/staging key layout lives in `core` (contract §4.2/§4.3);
//! this module re-exports the constructors so callers get them from one place
//! (`storage::blob_key` / `storage::staging_key`), matching the TS package's
//! `digest.ts` barrel.

pub use hooti_core::{assert_digest, blob_key, staging_key};

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    // Parity with packages/storage/src/digest.test.ts: stable CAS and staging keys.
    #[test]
    fn builds_stable_cas_and_staging_keys() {
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let digest = assert_digest(&format!("sha256:{hex}")).expect("valid digest");
        assert_eq!(blob_key(&digest), format!("blobs/sha2/2c/f2/{hex}"));
        assert_eq!(staging_key("upload-1", "/chunk"), "uploads/upload-1/chunk");
    }

    #[test]
    fn rejects_malformed_digests() {
        // Parity: digest.test.ts "rejects malformed digest strings".
        assert!(assert_digest("sha256:ABC").is_err());
        assert!(assert_digest("sha256:not-hex").is_err());
        assert!(assert_digest(&format!("md5:{}", "a".repeat(64))).is_err());
    }
}
