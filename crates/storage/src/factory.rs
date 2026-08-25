//! Factory building the default blob store from the validated environment.
//!
//! Port of the TS `createBlobStore()`/`blobStore` env-configured default
//! (`packages/storage/src/index.ts`), reading the `S3_*` fields of
//! `config::Env`.

use crate::error::Result;
use crate::s3::{S3BlobStore, S3BlobStoreOptions};

/// Builds [`S3BlobStore`] instances from `config::Env`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlobStoreFactory;

impl BlobStoreFactory {
    /// Construct the env-configured store (TS process-wide default).
    pub fn from_env(env: &config::Env) -> Result<S3BlobStore> {
        Self::from_options(S3BlobStoreOptions::from_env(env))
    }

    /// Construct from explicit options (TS `createBlobStore(opts)`); lets tests
    /// and alternate deployments inject an isolated config without touching env.
    pub fn from_options(options: S3BlobStoreOptions) -> Result<S3BlobStore> {
        S3BlobStore::new(options)
    }
}
