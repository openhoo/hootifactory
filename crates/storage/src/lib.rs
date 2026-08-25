//! BlobStore trait + S3 implementation (port of `packages/storage`).
//!
//! Contract: docs/ARCHITECTURE-RUST.md §4.3. Missing objects surface as
//! [`StorageError::NotFound`] ONLY for genuine absence (`NoSuchKey`-shaped
//! errors); auth/bucket/network failures stay generic errors.

pub mod error;
pub mod factory;
mod keys;
mod s3;

use std::time::Duration;

use async_trait::async_trait;
use aws_smithy_types::byte_stream::ByteStream;
use bytes::Bytes;
use futures::stream::BoxStream;

pub use crate::error::{Result, StorageError};
pub use crate::factory::BlobStoreFactory;
pub use crate::keys::{assert_digest, blob_key, staging_key};
pub use crate::s3::{
    BlobStat, DEFAULT_PRESIGN_TTL, PART_SIZE, PutResult, S3BlobStore, S3BlobStoreOptions,
};

/// Backend-agnostic content-addressable blob store (contract §4.3).
///
/// Digest-keyed methods operate on the immutable CAS via `hooti_core::blob_key`;
/// raw-key methods operate on staging keys for resumable uploads.
/// Authorization is NOT handled here — callers must authorize via the
/// blob_refs/repository layer before exposing bytes (TS parity).
#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn exists(&self, digest: &str) -> Result<bool>;
    async fn stat(&self, key: &str) -> Result<Option<BlobStat>>;
    async fn get_bytes(&self, key: &str) -> Result<Bytes>;
    fn get_stream(&self, key: &str) -> BoxStream<'static, Result<Bytes>>;
    async fn put_bytes(
        &self,
        key: &str,
        data: Bytes,
        known_digest: Option<&str>,
    ) -> Result<PutResult>;
    async fn put_stream(
        &self,
        key: &str,
        stream: ByteStream,
        expected_digest: Option<&str>,
    ) -> Result<PutResult>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn presign_get(&self, key: &str, expires_in: Duration) -> Result<String>;
    /// CopyObject fast path backing `promote_to_blob`'s dedup cascade.
    async fn copy(&self, from: &str, to: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parity: packages/storage/src/index.test.ts barrel shape — the canonical
    // CAS key derives from a digest through the re-exported constructor.
    #[test]
    fn barrel_reexports_key_constructors() {
        let digest = hooti_core::compute_digest(b"x");
        assert!(blob_key(&digest).starts_with("blobs/sha2/"));
    }
}
