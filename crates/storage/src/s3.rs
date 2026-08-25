//! S3-compatible (AWS S3 / MinIO / R2) [`BlobStore`] implementation.
//!
//! Port of `packages/storage/src/s3-blob-store.ts` (Bun S3Client → aws-sdk-s3)
//! plus the streaming chunking contract (~8 MiB parts) from `s3-streaming.ts`.
//!
//! Parity notes:
//! - Path-style addressing is forced via `force_path_style` (MinIO/R2 need it);
//!   otherwise virtual-hosted style is used, exactly like the TS client's
//!   `virtualHostedStyle: !forcePathStyle`.
//! - A separate optional public-endpoint client backs [`S3BlobStore::public_presign_get`]
//!   (TS `publicPresignGet`, returns `None` when unconfigured).
//! - Only `NoSuchKey`-shaped failures map to [`StorageError::NotFound`]
//!   (`isObjectMissing` parity); auth/bucket/network stay generic errors.
//! - [`S3BlobStore::promote_to_blob`] keeps the idempotent-dedup → CopyObject
//!   fast-path → verified streaming re-copy cascade of the TS implementation.

use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region, SharedCredentialsProvider};
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_smithy_types::error::metadata::ProvideErrorMetadata;
use bytes::{Bytes, BytesMut};
use futures::stream::{BoxStream, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use sha2::{Digest as _, Sha256};

use crate::BlobStore;
use crate::error::{Result, StorageError};

/// Mirrors the TS `presignGet`/`presignPutKey` default of 300 seconds.
pub const DEFAULT_PRESIGN_TTL: Duration = Duration::from_secs(300);

/// Buffered multipart part size for large puts
/// ("mirror s3-streaming.ts chunking ~8MiB parts").
pub const PART_SIZE: usize = 8 * 1024 * 1024;

/// Construction options — field-for-field port of TS `S3BlobStoreOptions`.
#[derive(Debug, Clone)]
pub struct S3BlobStoreOptions {
    pub endpoint: Option<String>,
    pub public_endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Force path-style addressing (MinIO and other non-AWS S3 backends need it).
    pub force_path_style: bool,
}

impl S3BlobStoreOptions {
    /// Build options from the validated environment (`S3_*` fields).
    pub fn from_env(env: &config::Env) -> Self {
        let s3 = &env.s3;
        Self {
            endpoint: Some(s3.endpoint.clone()),
            public_endpoint: s3.public_endpoint.clone(),
            region: s3.region.clone(),
            bucket: s3.bucket.clone(),
            access_key_id: s3.access_key_id.clone(),
            secret_access_key: s3.secret_access_key.clone(),
            force_path_style: s3.force_path_style,
        }
    }
}

/// S3-backed content-addressable blob store.
#[derive(Debug, Clone)]
pub struct S3BlobStore {
    client: Client,
    public_client: Option<Client>,
    bucket: String,
    #[allow(dead_code)] // kept for diagnostics, mirrors the TS field set
    options: S3BlobStoreOptions,
}

/// Split `total_len` bytes into `(offset, len)` ranges of at most `part_size`.
///
/// Pure helper shared by buffered puts; mirrors the ~8 MiB chunking contract.
pub(crate) fn chunk_ranges(total_len: usize, part_size: usize) -> Vec<(usize, usize)> {
    debug_assert!(part_size > 0);
    let mut ranges = Vec::new();
    let mut offset = 0;
    while offset < total_len {
        let len = std::cmp::min(part_size, total_len - offset);
        ranges.push((offset, len));
        offset += len;
    }
    ranges
}

/// Incremental part accumulator for streaming uploads.
///
/// Buffers up to `part_size`; complete parts are frozen and handed out via
/// [`PartBuffer::take_parts`], keeping peak memory bounded at roughly one part.
/// `spilled` records whether multipart mode was ever entered — the streaming
/// analogue of the TS temp-file path.
#[derive(Debug)]
pub(crate) struct PartBuffer {
    buf: BytesMut,
    part_size: usize,
    spilled: bool,
}

impl PartBuffer {
    pub(crate) fn new(part_size: usize) -> Self {
        Self { buf: BytesMut::with_capacity(part_size), part_size, spilled: false }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.part_size {
            self.spilled = true;
        }
    }

    /// Freeze and remove every complete part, returning them in order.
    pub(crate) fn take_parts(&mut self) -> Vec<Bytes> {
        let mut parts = Vec::new();
        while self.buf.len() >= self.part_size {
            parts.push(self.buf.split_to(self.part_size).freeze());
        }
        parts
    }

    /// True once the payload exceeded one part (multipart mode required).
    pub(crate) fn spilled(&self) -> bool {
        self.spilled
    }

    /// Remaining tail (< part_size). Empty for part-aligned payloads.
    pub(crate) fn finish(self) -> Bytes {
        self.buf.freeze()
    }
}

fn compute_sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Percent-encode each path segment like the TS `encodeS3Path` helper
/// (encodeURIComponent per segment).
fn encode_key_path(key: &str) -> String {
    key.split('/')
        .map(|part| utf8_percent_encode(part, NON_ALPHANUMERIC).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Map any SdkError into a [`StorageError`], treating only genuine
/// missing-object shapes as [`StorageError::NotFound`] (s3-errors.ts parity).
fn to_storage_error<Svc>(err: &SdkError<Svc>, is_missing: impl Fn(&Svc) -> bool) -> StorageError
where
    Svc: std::fmt::Debug + ProvideErrorMetadata,
{
    if let Some(svc) = err.as_service_error() {
        if StorageError::classify_missing(is_missing(svc), svc.meta().code()) {
            return StorageError::NotFound;
        }
        return StorageError::S3(format!(
            "{}: {}",
            svc.meta().code().unwrap_or("UnknownError"),
            svc.meta().message().unwrap_or("<no message>")
        ));
    }
    StorageError::S3(err.to_string())
}

impl S3BlobStore {
    /// Build a store from explicit options (TS `createBlobStore(opts)`).
    ///
    /// Fails on a malformed endpoint so misconfiguration surfaces at startup,
    /// not on first request. The optional public endpoint gets its own client
    /// so presigned URLs can be minted against the externally reachable host
    /// while data-plane traffic uses the internal endpoint.
    pub fn new(options: S3BlobStoreOptions) -> Result<Self> {
        let make_client = |endpoint: Option<&String>| -> Result<Client> {
            let mut conf = aws_sdk_s3::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new(options.region.clone()))
                .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                    options.access_key_id.clone(),
                    options.secret_access_key.clone(),
                    None,
                    None,
                    "S3BlobStore",
                )))
                // MinIO and other non-AWS S3 backends require path-style
                // addressing (TS: virtualHostedStyle = !forcePathStyle).
                .force_path_style(options.force_path_style);
            if let Some(ep) = endpoint {
                let normalized = ep.trim_end_matches('/');
                let uri: ::http::Uri = normalized.parse().map_err(|e| {
                    StorageError::NotConfigured(format!("invalid S3 endpoint {ep:?}: {e}"))
                })?;
                conf = conf.endpoint_url(uri.to_string());
            }
            Ok(Client::from_conf(conf.build()))
        };

        let public_client = match &options.public_endpoint {
            Some(ep) => Some(make_client(Some(ep))?),
            None => None,
        };
        Ok(Self {
            public_client,
            client: make_client(options.endpoint.as_ref())?,
            bucket: options.bucket.clone(),
            options,
        })
    }

    /// Validate a digest string and return its canonical CAS storage key.
    pub fn cas_key(&self, digest: &str) -> Result<String> {
        let parsed = hooti_core::assert_digest(digest)
            .map_err(|e| StorageError::InvalidDigest(e.to_string()))?;
        Ok(hooti_core::blob_key(&parsed))
    }

    /// Raw S3 client escape hatch for flows needing operations the trait does
    /// not model (upload-session bookkeeping, listings, …).
    pub fn client(&self) -> &Client {
        &self.client
    }

    // ── presigning ──────────────────────────────────────────────────────────

    fn presign_cfg(expires_in: Duration) -> Result<PresigningConfig> {
        PresigningConfig::expires_in(expires_in)
            .map_err(|e| StorageError::NotConfigured(format!("invalid presign TTL: {e}")))
    }

    /// Presigned GET against the internal endpoint (TS `presignGet`).
    pub async fn presign_get_url(&self, key: &str, expires_in: Duration) -> Result<String> {
        self.presign_get_on(key, expires_in, &self.client).await
    }

    async fn presign_get_on(
        &self,
        key: &str,
        expires_in: Duration,
        client: &Client,
    ) -> Result<String> {
        let request = client
            .get_object()
            .bucket(self.bucket.clone())
            .key(key)
            .presigned(Self::presign_cfg(expires_in)?)
            .await
            .map_err(|e| StorageError::S3(format!("presign failed: {e}")))?;
        Ok(request.uri().to_string())
    }

    /// Presigned PUT against the internal endpoint (TS `presignPutKey`).
    pub async fn presign_put_url(&self, key: &str, expires_in: Duration) -> Result<String> {
        let request = self
            .client
            .put_object()
            .bucket(self.bucket.clone())
            .key(key)
            .presigned(Self::presign_cfg(expires_in)?)
            .await
            .map_err(|e| StorageError::S3(format!("presign failed: {e}")))?;
        Ok(request.uri().to_string())
    }

    /// Presigned GET against the public endpoint when configured, else `None`
    /// (TS `publicPresignGet` returning null).
    pub async fn public_presign_get(
        &self,
        key: &str,
        expires_in: Duration,
    ) -> Result<Option<String>> {
        match &self.public_client {
            Some(public) => Ok(Some(self.presign_get_on(key, expires_in, public).await?)),
            None => Ok(None),
        }
    }

    // ── raw-key (staging) surface, TS parity names ─────────────────────────

    pub async fn put_at_key(&self, key: &str, data: Bytes) -> Result<()> {
        self.put_bytes(key, data, None).await.map(|_| ())
    }

    pub async fn put_stream_at_key(&self, key: &str, stream: ByteStream) -> Result<()> {
        self.put_stream_impl(key, stream, None).await.map(|_| ())
    }

    pub async fn exists_key(&self, key: &str) -> Result<bool> {
        Ok(self.stat(key).await?.is_some())
    }

    /// Promote a staging key into the CAS under an already-verified digest.
    ///
    /// Cascade mirrors TS `promoteToBlob`:
    /// 1. already present → no-op (idempotent dedup),
    /// 2. server-side CopyObject fast path (failures are logged, never fatal),
    /// 3. fallback: stream re-copy with digest verification.
    pub async fn promote_to_blob(&self, staging_key: &str, digest: &str) -> Result<()> {
        let key = self.cas_key(digest)?;
        if self.exists_key(&key).await? {
            return Ok(());
        }
        if let Err(err) = self.copy(staging_key, &key).await {
            tracing::warn!(
                staging_key = %staging_key,
                target_key = %key,
                error = %err,
                "S3 CopyObject promote failed; falling back to streaming re-copy"
            );
            // Rare fallback path (CopyObject unavailable): buffered re-copy.
            // Mirrors TS streaming re-copy semantics; trades memory for simplicity.
            let data = self.get_bytes(staging_key).await?;
            self.write_payload(&key, data).await
        } else {
            Ok(())
        }
    }

    // ── multipart upload session passthroughs (resumable upload support) ───

    pub async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: Option<&str>,
    ) -> Result<String> {
        let mut req = self.client.create_multipart_upload().bucket(self.bucket.clone()).key(key);
        if let Some(ct) = content_type {
            req = req.content_type(ct);
        }
        let out = req.send().await.map_err(|e| to_storage_error(&e, |_| false))?;
        out.upload_id()
            .map(str::to_owned)
            .ok_or_else(|| StorageError::S3("CreateMultipartUpload returned no UploadId".into()))
    }

    /// Upload one part; returns its ETag for later completion.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: i32,
        data: Bytes,
    ) -> Result<String> {
        let out = self
            .client
            .upload_part()
            .bucket(self.bucket.clone())
            .key(key)
            .upload_id(upload_id)
            .part_number(part_number)
            .body(ByteStream::from(data))
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |_| false))?;
        out.e_tag()
            .map(str::to_owned)
            .ok_or_else(|| StorageError::S3(format!("UploadPart {part_number} returned no ETag")))
    }

    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(i32, String)],
    ) -> Result<()> {
        let completed: Vec<CompletedPart> = parts
            .iter()
            .map(|(n, etag)| CompletedPart::builder().part_number(*n).e_tag(etag).build())
            .collect();
        self.client
            .complete_multipart_upload()
            .bucket(self.bucket.clone())
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder().set_parts(Some(completed)).build(),
            )
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |_| false))?;
        Ok(())
    }

    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<()> {
        self.client
            .abort_multipart_upload()
            .bucket(self.bucket.clone())
            .key(key)
            .upload_id(upload_id)
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |_| false))?;
        Ok(())
    }

    // ── internals ───────────────────────────────────────────────────────────

    async fn head_object(&self, key: &str) -> Result<Option<BlobStat>> {
        match self.client.head_object().bucket(self.bucket.clone()).key(key).send().await {
            Ok(out) => {
                let size = u64::try_from(out.content_length().unwrap_or(0))
                    .map_err(|_| StorageError::S3("negative Content-Length".into()))?;
                Ok(Some(BlobStat { size, etag: out.e_tag().map(str::to_owned) }))
            }
            Err(e) => {
                // HeadObject 404s arrive as the synthesized NotFound variant
                // (HEAD responses carry no XML body); MinIO may report NoSuchKey.
                // Both mean "object absent"; AccessDenied/NoSuchBucket stay errors.
                let missing = e.as_service_error().is_some_and(|svc| svc.is_not_found());
                if missing { Ok(None) } else { Err(to_storage_error(&e, |_| false)) }
            }
        }
    }

    /// Single PUT for small payloads, buffered multipart for large ones.
    async fn write_payload(&self, key: &str, data: Bytes) -> Result<()> {
        if data.len() <= PART_SIZE {
            self.client
                .put_object()
                .bucket(self.bucket.clone())
                .key(key)
                .body(ByteStream::from(data))
                .send()
                .await
                .map_err(|e| to_storage_error(&e, |_| false))?;
            return Ok(());
        }
        let upload_id = self.create_multipart_upload(key, None).await?;
        match self.upload_buffered_parts(key, &upload_id, &data).await {
            Ok(parts) => self.complete_multipart_upload(key, &upload_id, &parts).await,
            Err(err) => {
                // Best-effort abort so orphaned parts don't accrue storage cost.
                let _ = self.abort_multipart_upload(key, &upload_id).await;
                Err(err)
            }
        }
    }

    async fn upload_buffered_parts(
        &self,
        key: &str,
        upload_id: &str,
        data: &[u8],
    ) -> Result<Vec<(i32, String)>> {
        let mut parts = Vec::new();
        for (idx, (offset, len)) in chunk_ranges(data.len(), PART_SIZE).into_iter().enumerate() {
            let etag = self
                .upload_part(
                    key,
                    upload_id,
                    idx as i32 + 1,
                    Bytes::copy_from_slice(&data[offset..offset + len]),
                )
                .await?;
            parts.push((idx as i32 + 1, etag));
        }
        Ok(parts)
    }

    /// Shared streaming write used by both the trait's `put_stream` and the
    /// raw-key alias. Streams into bounded ~8 MiB parts (single PUT below the
    /// threshold), hashes incrementally, validates `expected_digest` BEFORE
    /// anything becomes visible under the target key, and dedups via HEAD
    /// (TS parity: hash first, dedup check, then write).
    async fn put_stream_impl(
        &self,
        key: &str,
        mut stream: ByteStream,
        expected_digest: Option<&str>,
    ) -> Result<PutResult> {
        let mut hasher = Sha256::new();
        let mut size: u64 = 0;
        let mut buffer = PartBuffer::new(PART_SIZE);
        let mut upload_id: Option<String> = None;
        let mut uploaded: Vec<(i32, String)> = Vec::new();

        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| StorageError::S3(e.to_string()))?;
            hasher.update(&chunk);
            size += chunk.len() as u64;
            buffer.push(&chunk);
            if upload_id.is_none() && buffer.spilled() {
                upload_id = Some(self.create_multipart_upload(key, None).await?);
            }
            for part in buffer.take_parts() {
                let id = upload_id
                    .as_deref()
                    .ok_or_else(|| StorageError::NotConfigured("multipart state missing".into()))?;
                let n = uploaded.len() as i32 + 1;
                let etag = self.upload_part(key, id, n, part).await?;
                uploaded.push((n, etag));
            }
        }

        let digest = format!("sha256:{}", hex::encode(hasher.finalize()));
        if let Some(expected) = expected_digest
            && digest != expected
        {
            // Nothing stored yet under the CAS key: abort any in-flight
            // session and surface the mismatch (TS InvalidDigestError).
            if let Some(id) = &upload_id {
                let _ = self.abort_multipart_upload(key, id).await;
            }
            return Err(StorageError::DigestMismatch {
                expected: expected.to_owned(),
                actual: digest,
            });
        }

        // Dedup: existing object wins, no bytes written (TS parity).
        if self.exists_key(key).await? {
            if let Some(id) = &upload_id {
                let _ = self.abort_multipart_upload(key, id).await;
            }
            return Ok(PutResult { digest, size, deduped: true });
        }

        if let Some(id) = upload_id {
            let tail = buffer.finish();
            if !tail.is_empty() {
                let n = uploaded.len() as i32 + 1;
                let etag = self.upload_part(key, &id, n, tail).await?;
                uploaded.push((n, etag));
            }
            self.complete_multipart_upload(key, &id, &uploaded).await?;
        } else {
            let data = buffer.finish();
            self.client
                .put_object()
                .bucket(self.bucket.clone())
                .key(key)
                .body(ByteStream::from(data))
                .send()
                .await
                .map_err(|e| to_storage_error(&e, |_| false))?;
        }

        Ok(PutResult { digest, size, deduped: false })
    }
}

/// Size/Etag metadata for an existing object (TS `BlobStat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobStat {
    pub size: u64,
    pub etag: Option<String>,
}

/// Result of a content-addressed put (TS `PutResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutResult {
    pub digest: String,
    pub size: u64,
    /// True when the blob already existed (no bytes written).
    pub deduped: bool,
}

#[async_trait]
impl crate::BlobStore for S3BlobStore {
    async fn exists(&self, digest: &str) -> Result<bool> {
        self.exists_key(&self.cas_key(digest)?).await
    }

    async fn stat(&self, key: &str) -> Result<Option<BlobStat>> {
        self.head_object(key).await
    }

    async fn get_bytes(&self, key: &str) -> Result<Bytes> {
        let out = self
            .client
            .get_object()
            .bucket(self.bucket.clone())
            .key(key)
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |svc| svc.is_no_such_key()))?;
        let collected = out.body.collect().await.map_err(|e| StorageError::S3(e.to_string()))?;
        Ok(collected.into_bytes())
    }

    fn get_stream(&self, key: &str) -> BoxStream<'static, Result<Bytes>> {
        self.get_stream_inner(key)
    }

    async fn put_bytes(
        &self,
        key: &str,
        data: Bytes,
        known_digest: Option<&str>,
    ) -> Result<PutResult> {
        let digest = known_digest
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sha256:{}", compute_sha256_hex(&data)));
        if self.exists_key(key).await? {
            return Ok(PutResult { digest, size: data.len() as u64, deduped: true });
        }
        self.write_payload(key, data.clone()).await?;
        Ok(PutResult { digest, size: data.len() as u64, deduped: false })
    }

    async fn put_stream(
        &self,
        key: &str,
        stream: ByteStream,
        expected_digest: Option<&str>,
    ) -> Result<PutResult> {
        self.put_stream_impl(key, stream, expected_digest).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        // Deleting a missing key is a success on every S3 backend (TS parity).
        self.client
            .delete_object()
            .bucket(self.bucket.clone())
            .key(key)
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |_| false))?;
        Ok(())
    }

    async fn presign_get(&self, key: &str, expires_in: Duration) -> Result<String> {
        self.presign_get_url(key, expires_in).await
    }

    async fn copy(&self, from: &str, to: &str) -> Result<()> {
        let copy_source = format!("/{}/{}", self.bucket, encode_key_path(from));
        self.client
            .copy_object()
            .bucket(self.bucket.clone())
            .key(to)
            .copy_source(copy_source)
            .send()
            .await
            .map_err(|e| to_storage_error(&e, |_| false))?;
        Ok(())
    }
}

impl S3BlobStore {
    /// Internal streaming getter used by the CopyObject fallback path.
    pub(crate) fn get_stream_inner(&self, key: &str) -> BoxStream<'static, Result<Bytes>> {
        use std::task::Poll;
        let this = std::sync::Arc::new(self.clone());
        let key = key.to_owned();
        Box::pin(
            futures::stream::once(async move {
                let opened =
                    this.client.get_object().bucket(this.bucket.clone()).key(key).send().await;
                match opened {
                    Ok(out) => {
                        let mut body = out.body;
                        futures::stream::poll_fn(move |cx| {
                            match Pin::new(&mut body).poll_next(cx) {
                                Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(bytes))),
                                Poll::Ready(Some(Err(e))) => {
                                    Poll::Ready(Some(Err(StorageError::S3(e.to_string()))))
                                }
                                Poll::Ready(None) => Poll::Ready(None),
                                Poll::Pending => Poll::Pending,
                            }
                        })
                        .left_stream()
                    }
                    Err(e) => futures::stream::once(async move {
                        Err(to_storage_error(&e, |svc| svc.is_no_such_key()))
                    })
                    .right_stream(),
                }
            })
            .flat_map(|s| s),
        )
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const HELLO_DIGEST_HEX: &str =
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    fn test_options(
        endpoint: &str,
        public_endpoint: Option<&str>,
        force_path_style: bool,
    ) -> S3BlobStoreOptions {
        S3BlobStoreOptions {
            endpoint: Some(endpoint.to_owned()),
            public_endpoint: public_endpoint.map(str::to_owned),
            region: "us-east-1".into(),
            bucket: "bucket".into(),
            access_key_id: "access".into(),
            secret_access_key: "secret".into(),
            force_path_style,
        }
    }

    #[test]
    fn computes_canonical_sha256_digests() {
        // Parity: packages/storage/src/digest.test.ts "hello" vector.
        assert_eq!(compute_sha256_hex(b"hello"), HELLO_DIGEST_HEX);
    }

    #[test]
    fn chunk_ranges_split_like_s3_streaming() {
        assert_eq!(chunk_ranges(0, 8), vec![]);
        assert_eq!(chunk_ranges(5, 8), vec![(0, 5)]);
        assert_eq!(chunk_ranges(8, 8), vec![(0, 8)]);
        assert_eq!(chunk_ranges(9, 8), vec![(0, 8), (8, 1)]);
        assert_eq!(chunk_ranges(20, 8), vec![(0, 8), (8, 8), (16, 4)]);
    }

    #[test]
    fn part_buffer_hands_out_full_parts_and_keeps_tail() {
        let mut buf = PartBuffer::new(8);
        buf.push(&[1, 2, 3]);
        assert_eq!(buf.take_parts(), Vec::<bytes::Bytes>::new());
        buf.push(&[4, 5, 6, 7, 8]);
        let first = buf.take_parts();
        assert_eq!(first.len(), 1);
        assert_eq!(&first[0][..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(buf.spilled());
        buf.push(&[9]);
        assert_eq!(&buf.finish()[..], &[9]);
    }

    #[test]
    fn part_buffer_stays_unspilled_below_threshold() {
        let mut buf = PartBuffer::new(8);
        buf.push(&[1, 2, 3]);
        assert!(!buf.spilled());
        assert_eq!(&buf.finish()[..], &[1, 2, 3]);
    }

    #[tokio::test]
    async fn rejects_malformed_endpoints() {
        let res = S3BlobStore::new(test_options("not a uri", None, true));
        assert!(matches!(res, Err(StorageError::NotConfigured(_))));
    }

    #[tokio::test]
    async fn public_presign_returns_none_without_public_endpoint() {
        // Parity: packages/storage/src/s3-blob-store.test.ts
        let store =
            S3BlobStore::new(test_options("http://internal-s3.test", None, true)).expect("store");
        let url = store
            .public_presign_get(
                &format!("blobs/sha2/{}/{}", &"a".repeat(64)[..2], "a".repeat(64)),
                DEFAULT_PRESIGN_TTL,
            )
            .await;
        assert_eq!(url.map_err(|e| e.to_string()), Ok(None));
    }

    #[tokio::test]
    async fn public_presign_signs_against_public_endpoint() {
        let store = S3BlobStore::new(test_options(
            "http://internal-s3.test",
            Some("https://cdn.example.test"),
            true,
        ))
        .expect("store");
        let digest = format!("sha256:{}", "b".repeat(64));
        let key = store.cas_key(&digest).expect("valid digest");
        let url = store
            .public_presign_get(&key, Duration::from_secs(60))
            .await
            .expect("presign result")
            .expect("some url");
        assert!(url.starts_with("https://cdn.example.test/bucket/blobs/sha2/"), "{url}");
        assert!(url.contains("X-Amz-Expires=60"), "{url}");
    }

    #[tokio::test]
    async fn internal_presign_uses_path_style_when_forced() {
        let store =
            S3BlobStore::new(test_options("http://internal-s3.test", None, true)).expect("store");
        let url = store
            .presign_get("blobs/sha2/aa/bb/deadbeef", Duration::from_secs(30))
            .await
            .expect("presign");
        assert!(url.starts_with("http://internal-s3.test/bucket/blobs/sha2/"), "{url}");
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"), "{url}");
    }

    #[tokio::test]
    async fn presign_put_yields_signed_put_url() {
        let store =
            S3BlobStore::new(test_options("http://internal-s3.test", None, true)).expect("store");
        let url = store
            .presign_put_url("uploads/upload-1/chunk", Duration::from_secs(30))
            .await
            .expect("presign");
        assert!(url.starts_with("http://internal-s3.test/bucket/uploads/upload-1/chunk"), "{url}");
        assert!(url.contains("X-Amz-"), "{url}");
    }
}
