//! Content-addressable blob lifecycle — port of
//! `packages/registry-platform/src/content/blobs.ts`.
//!
//! Concurrency contract:
//! - Per-digest serialization uses `pg_advisory_xact_lock(hashtextextended(digest, 0))`
//!   ([`lock_digest_tx`]); multi-digest callers MUST go through
//!   [`lock_digests_tx`], which dedups and sorts so acquisition order is
//!   deadlock-free.
//! - `blob_refs` refcounts: the DB trigger decrements on DELETE only; the
//!   INSERT-side increment lives HERE ([`increment_blob_ref_count_tx`] / the
//!   ensure paths) so inserts are never double-counted.
//! - The CAS put happens BEFORE any transaction so a slow object-store write
//!   cannot idle a Postgres transaction or pin advisory locks; a stat re-check
//!   under the digest lock detects a GC reclaim racing the put.

use bytes::Bytes;
use db::Db;
use futures::StreamExt;
use hooti_core::{Errors, assert_digest, blob_key};
use registry::{BlobPut, ByteStream, EnsuredBlobRef, ServeBlobRefKey, StagedBlobStat, StoredBlob};
use sqlx::PgConnection;
use storage::{BlobStat, BlobStore};

pub type DataResult<T> = Result<T, hooti_core::RegistryError>;

pub(crate) fn internal(
    context: &'static str,
    err: impl std::fmt::Display,
) -> hooti_core::RegistryError {
    tracing::error!(context, error = %err, "registry-platform storage/db failure");
    hooti_core::RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("{context} failed"),
    )
}

/// Canonical CAS storage key for a digest string.
pub(crate) fn cas_storage_key(digest: &str) -> DataResult<String> {
    let parsed = assert_digest(digest).map_err(|e| {
        hooti_core::RegistryError::new(
            http::StatusCode::BAD_REQUEST,
            hooti_core::RegistryErrorCode::DigestInvalid,
            e.to_string(),
        )
    })?;
    Ok(blob_key(&parsed))
}

// ---- byte-stream adapters ---------------------------------------------------

/// Adapt a `registry::ByteStream` into an AWS SDK byte stream (http-body 1.x).
/// The boxed stream is only `Send`, so the mutex supplies the required `Sync`.
struct StreamBody1x(std::sync::Mutex<registry::ByteStream>);

impl http_body::Body for StreamBody1x {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        use futures::Stream;
        let mut stream = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::pin::Pin::new(&mut *stream).poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

pub(crate) fn registry_stream_into_aws(
    stream: ByteStream,
) -> aws_smithy_types::byte_stream::ByteStream {
    aws_smithy_types::byte_stream::ByteStream::from_body_1_x(StreamBody1x(std::sync::Mutex::new(
        stream,
    )))
}

/// Map a storage stream into a seam byte stream (`readKey`-style: missing
/// objects surface as errors, never empty success).
pub(crate) fn storage_stream_into_registry(
    stream: futures::stream::BoxStream<'static, Result<Bytes, storage::StorageError>>,
) -> ByteStream {
    stream
        .map(|chunk| match chunk {
            Ok(b) => Ok(b),
            Err(e) => Err(internal("storage read", e)),
        })
        .boxed()
}

// ---- advisory locks ---------------------------------------------------------

/// `pg_advisory_xact_lock(hashtextextended(digest, 0))` inside the caller's
/// transaction (`lockDigestTx`).
///
/// Takes `&mut PgConnection` (a transaction derefs to it) so multiple calls can
/// share one connection/transaction.
pub async fn lock_digest_tx(conn: &mut PgConnection, digest: &str) -> DataResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(digest)
        .execute(&mut *conn)
        .await
        .map_err(|e| internal("advisory lock", e))?;
    Ok(())
}

/// Acquire advisory xact locks for a deduped, sorted set of digests
/// (`lockDigestsTx`) — sorted order makes multi-lock acquisition deadlock-safe.
pub async fn lock_digests_tx(conn: &mut PgConnection, digests: &[String]) -> DataResult<()> {
    let mut locks: Vec<&String> = digests.iter().collect();
    locks.sort();
    locks.dedup();
    for digest in locks {
        lock_digest_tx(conn, digest).await?;
    }
    Ok(())
}

// ---- GC / discard -----------------------------------------------------------

/// Best-effort CAS reclaim for a `pending_delete`, zero-ref blob after the
/// grace period (`reclaimUnreferencedCasBlob`). The digest lock serializes
/// against concurrent re-references; the S3 delete happens under it like TS.
async fn reclaim_unreferenced_cas_blob(
    db: &Db,
    storage: &dyn BlobStore,
    digest: &str,
    grace: chrono::Duration,
) -> DataResult<bool> {
    let cutoff = chrono::Utc::now() - grace;
    let mut tx = db.pool().begin().await.map_err(|e| internal("gc tx", e))?;
    lock_digest_tx(&mut tx, digest).await?;
    let deleted: Option<(String,)> = sqlx::query_as(
        "DELETE FROM blobs WHERE digest = $1 AND ref_count = 0 AND state = 'pending_delete' \
         AND (pending_since IS NULL OR pending_since <= $2) RETURNING digest",
    )
    .bind(digest)
    .bind(cutoff)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("gc delete", e))?;
    let Some((deleted_digest,)) = deleted else {
        return Ok(false);
    };
    let key = cas_storage_key(&deleted_digest)?;
    storage.delete(&key).await.map_err(|e| internal("gc s3", e))?;
    tx.commit().await.map_err(|e| internal("gc commit", e))?;
    Ok(true)
}

/// Best-effort CAS reclaim (`deleteUnreferencedCasBlob`) — failures are logged
/// and swallowed so a later retention/GC pass can retry.
pub async fn delete_unreferenced_cas_blob(
    db: &Db,
    storage: &dyn BlobStore,
    digest: &str,
    grace_seconds: i64,
) {
    let grace = chrono::Duration::seconds(grace_seconds.max(0));
    if let Err(err) = reclaim_unreferenced_cas_blob(db, storage, digest, grace).await {
        tracing::warn!(digest, error = %err, "unreferenced CAS blob reclaim failed; will retry");
    }
}

/// Roll back a non-deduped put whose transaction failed
/// (`discardUncommittedBlobPut`). Deduped puts share an existing object and are
/// left alone; DB correctness must never depend on S3 cleanup succeeding.
pub async fn discard_uncommitted_blob_put(
    db: &Db,
    storage: &dyn BlobStore,
    put: Option<&BlobPut>,
) -> DataResult<()> {
    let Some(put) = put else { return Ok(()) };
    if put.deduped {
        return Ok(());
    }
    let attempt: DataResult<()> = discard_attempt(db, storage, put).await;
    match attempt {
        Ok(()) => Ok(()),
        Err(err) => {
            tracing::debug!(error = %err, "discard of uncommitted blob put failed");
            Ok(())
        }
    }
}

/// Transactional half of [`discard_uncommitted_blob_put`].
async fn discard_attempt(db: &Db, storage: &dyn BlobStore, put: &BlobPut) -> DataResult<()> {
    {
        let mut tx = db.pool().begin().await.map_err(|e| internal("discard tx", e))?;
        lock_digest_tx(&mut tx, &put.digest).await?;
        let row: Option<(String,)> =
            sqlx::query_as("SELECT digest FROM blobs WHERE digest = $1 LIMIT 1")
                .bind(&put.digest)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| internal("discard select", e))?;
        if row.is_none() {
            // No committed row → the staged CAS object is orphaned; remove it.
            let key = cas_storage_key(&put.digest)?;
            if let Err(err) = storage.delete(&key).await {
                tracing::debug!(digest = %put.digest, error = %err, "staged CAS cleanup failed");
            }
        }
        tx.commit().await.map_err(|e| internal("discard commit", e))?;
        Ok(())
    }
}

// ---- tx-level primitives ----------------------------------------------------

/// Insert-or-reactivate the blob row (`ensureActiveBlobTx`): an existing
/// `pending_delete` row flips back to `active` so GC cannot reclaim it.
pub async fn ensure_active_blob_tx(
    conn: &mut sqlx::PgConnection,
    put: &BlobPut,
    media_type: Option<&str>,
) -> DataResult<()> {
    let executor = &mut *conn;
    let storage_key = cas_storage_key(&put.digest)?;
    let created: Option<(String,)> = sqlx::query_as(
        "INSERT INTO blobs (digest, size_bytes, storage_key, media_type, ref_count, state) \
         VALUES ($1, $2, $3, $4, 0, 'active') ON CONFLICT DO NOTHING RETURNING digest",
    )
    .bind(&put.digest)
    .bind(put.size)
    .bind(&storage_key)
    .bind(media_type)
    .fetch_optional(&mut *executor)
    .await
    .map_err(|e| internal("blob upsert", e))?;
    if created.is_none() {
        sqlx::query(
            "UPDATE blobs SET state = 'active', pending_since = NULL, updated_at = now() \
             WHERE digest = $1 AND state = 'pending_delete'",
        )
        .bind(&put.digest)
        .execute(executor)
        .await
        .map_err(|e| internal("blob reactivate", e))?;
    }
    Ok(())
}

/// Idempotent `(kind, repository, scope, digest)` blob-ref insert
/// (`insertBlobRefTx`). Returns `{ id, created }`; callers increment
/// `blobs.ref_count` exactly when `created` is true.
pub async fn insert_blob_ref_tx(
    conn: &mut sqlx::PgConnection,
    repository_id: uuid::Uuid,
    r: &ServeBlobRefKey,
) -> DataResult<(uuid::Uuid, bool)> {
    let executor = &mut *conn;
    let inserted: Option<(uuid::Uuid,)> = sqlx::query_as(
        "INSERT INTO blob_refs (digest, kind, repository_id, scope) VALUES ($1, $2, $3, $4) \
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(&r.digest)
    .bind(&r.kind)
    .bind(repository_id)
    .bind(&r.scope)
    .fetch_optional(&mut *executor)
    .await
    .map_err(|e| internal("blob ref insert", e))?;
    if let Some((id,)) = inserted {
        return Ok((id, true));
    }
    let existing: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM blob_refs \
         WHERE repository_id = $1 AND digest = $2 AND kind = $3 AND scope = $4 LIMIT 1",
    )
    .bind(repository_id)
    .bind(&r.digest)
    .bind(&r.kind)
    .bind(&r.scope)
    .fetch_optional(executor)
    .await
    .map_err(|e| internal("blob ref reselect", e))?;
    existing
        .map(|(id,)| (id, false))
        .ok_or_else(|| internal("blob ref resolution", "no row after conflict"))
}

/// Application-side refcount increment (`incrementBlobRefCountTx`) — the DB
/// trigger only owns the DELETE side by design (never double-count inserts).
pub async fn increment_blob_ref_count_tx(
    conn: &mut sqlx::PgConnection,
    digest: &str,
) -> DataResult<()> {
    sqlx::query("UPDATE blobs SET ref_count = ref_count + 1, updated_at = now() WHERE digest = $1")
        .bind(digest)
        .execute(conn)
        .await
        .map_err(|e| internal("refcount bump", e))?;
    Ok(())
}

/// Shared post-put commit body (`commitBlobPutTx`): quota-lock, org-level
/// dedup charge, active-blob ensure, ref insert, then refcount/quota bumps.
/// The CAS put must already have happened.
#[allow(clippy::too_many_arguments)]
pub async fn commit_blob_put_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    put: &BlobPut,
    media_type: Option<&str>,
    kind: &str,
    scope: &str,
) -> DataResult<StoredBlob> {
    use crate::governance::quota::{
        adjust_storage_used_tx, assert_storage_quota_row_allows, lock_org_quota_tx,
        org_already_references_digest_tx,
    };
    let quota = lock_org_quota_tx(&mut **tx, org_id).await?;
    let charge_org = !org_already_references_digest_tx(&mut **tx, org_id, &put.digest).await?;
    if charge_org {
        assert_storage_quota_row_allows(quota, put.size)?;
    }

    ensure_active_blob_tx(tx, put, media_type).await?;
    let (ref_id, created) = insert_blob_ref_tx(
        tx,
        repository_id,
        &ServeBlobRefKey {
            digest: put.digest.clone(),
            kind: kind.to_owned(),
            scope: scope.to_owned(),
        },
    )
    .await?;
    if created {
        increment_blob_ref_count_tx(tx, &put.digest).await?;
        if charge_org {
            adjust_storage_used_tx(&mut **tx, org_id, put.size).await?;
        }
    }
    Ok(StoredBlob {
        digest: put.digest.clone(),
        size: put.size,
        deduped: put.deduped,
        ref_created: created,
        blob_ref_id: ref_id.to_string(),
    })
}

/// Commit an already-uploaded blob with a fresh ref under its digest lock,
/// verifying the object still exists at commit time (`commitUploadedBlobRefTx`).
/// A GC sweep takes the same lock before reclaiming, so this detects reclaimed
/// bytes instead of committing a dangling blob row.
#[allow(clippy::too_many_arguments)]
pub async fn commit_uploaded_blob_ref_tx(
    conn: &mut PgConnection,
    storage: &dyn BlobStore,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    put: &BlobPut,
    media_type: Option<&str>,
    kind: &str,
    scope: &str,
) -> DataResult<StoredBlob> {
    lock_digest_tx(&mut *conn, &put.digest).await?;
    let key = cas_storage_key(&put.digest)?;
    let stat = storage.stat(&key).await.map_err(|e| internal("stat", e))?;
    if stat.is_none() {
        return Err(Errors::blob_unknown(Some(serde_json::json!({ "digest": put.digest }))));
    }
    // Run the shared body on the same connection/transaction the caller opened.
    use crate::governance::quota::{
        adjust_storage_used_tx, assert_storage_quota_row_allows, lock_org_quota_tx,
        org_already_references_digest_tx,
    };
    let quota = lock_org_quota_tx(&mut *conn, org_id).await?;
    let charge_org = !org_already_references_digest_tx(&mut *conn, org_id, &put.digest).await?;
    if charge_org {
        assert_storage_quota_row_allows(quota, put.size)?;
    }
    ensure_active_blob_tx(&mut *conn, put, media_type).await?;
    let (ref_id, created) = insert_blob_ref_tx(
        &mut *conn,
        repository_id,
        &ServeBlobRefKey {
            digest: put.digest.clone(),
            kind: kind.to_owned(),
            scope: scope.to_owned(),
        },
    )
    .await?;
    if created {
        increment_blob_ref_count_tx(&mut *conn, &put.digest).await?;
        if charge_org {
            adjust_storage_used_tx(&mut *conn, org_id, put.size).await?;
        }
    }
    Ok(StoredBlob {
        digest: put.digest.clone(),
        size: put.size,
        deduped: put.deduped,
        ref_created: created,
        blob_ref_id: ref_id.to_string(),
    })
}

// ---- CAS puts ---------------------------------------------------------------

/// Stream into a fresh staging key, then promote to the CAS key once the digest
/// is known (platform-side counterpart of the store's staged-upload design;
/// mirrors TS `blobStore.putStream` end-to-end behavior including dedup).
pub(crate) async fn cas_put_stream(
    storage: &dyn BlobStore,
    stream: ByteStream,
    expected_digest: Option<String>,
) -> DataResult<BlobPut> {
    let staging_key = hooti_core::staging_key(&format!("upload-{}", uuid::Uuid::now_v7()), "");
    let result = storage
        .put_stream(&staging_key, registry_stream_into_aws(stream), expected_digest.as_deref())
        .await
        .map_err(|e| match e {
            storage::StorageError::DigestMismatch { expected, actual } => Errors::digest_invalid(
                Some(serde_json::json!({ "expected": expected, "actual": actual })),
            ),
            storage::StorageError::InvalidDigest(reason) => {
                Errors::digest_invalid(Some(serde_json::json!({ "reason": reason })))
            }
            other => internal("cas put", other),
        })?;
    let cas_key = cas_storage_key(&result.digest)?;
    let deduped = match storage.stat(&cas_key).await {
        Ok(stat) => stat.is_some(),
        Err(e) => {
            let _ = storage.delete(&staging_key).await;
            return Err(internal("cas stat", e));
        }
    };
    if !deduped && let Err(e) = storage.copy(&staging_key, &cas_key).await {
        let _ = storage.delete(&staging_key).await;
        return Err(internal("cas promote", e));
    }
    if let Err(e) = storage.delete(&staging_key).await {
        tracing::debug!(staging_key = %staging_key, error = %e, "staging cleanup failed");
    }
    Ok(BlobPut { digest: result.digest, size: result.size as i64, deduped })
}

/// CAS put without a blob ref (`uploadBlobStream`).
pub async fn upload_blob_stream(
    storage: &dyn BlobStore,
    stream: ByteStream,
    expected_digest: Option<&str>,
) -> DataResult<BlobPut> {
    cas_put_stream(storage, stream, expected_digest.map(str::to_owned)).await
}

/// Shared tail of the store-with-ref paths (`commitPutWithCleanup`): commit
/// under the digest lock; on failure roll back the non-deduped put.
#[allow(clippy::too_many_arguments)]
async fn commit_put_with_cleanup(
    db: &Db,
    storage: &dyn BlobStore,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    put: &BlobPut,
    media_type: Option<&str>,
    kind: &str,
    scope: &str,
) -> DataResult<StoredBlob> {
    let mut tx = db.pool().begin().await.map_err(|e| internal("commit tx", e))?;
    match commit_uploaded_blob_ref_tx(
        &mut tx,
        storage,
        org_id,
        repository_id,
        put,
        media_type,
        kind,
        scope,
    )
    .await
    {
        Ok(stored) => {
            tx.commit().await.map_err(|e| internal("commit", e))?;
            Ok(stored)
        }
        Err(err) => {
            let _ = tx.rollback().await;
            discard_uncommitted_blob_put(db, storage, Some(put)).await.ok();
            Err(err)
        }
    }
}

/// Store exact bytes and create a blob ref (`storeBlobWithRef`), with the
/// org-quota pre-check outside the transaction (TS order preserved).
#[allow(clippy::too_many_arguments)]
pub async fn store_blob_with_ref(
    db: &Db,
    storage: &dyn BlobStore,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    data: Bytes,
    media_type: Option<&str>,
    kind: &str,
    scope: &str,
) -> DataResult<StoredBlob> {
    use crate::governance::quota::assert_storage_quota;
    let digest = hooti_core::compute_digest(&data).as_str().to_owned();
    let pool: &sqlx::PgPool = db.pool();
    let existing: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT br.id FROM blob_refs br INNER JOIN repositories r ON r.id = br.repository_id \
         WHERE r.org_id = $1 AND br.digest = $2 LIMIT 1",
    )
    .bind(org_id)
    .bind(&digest)
    .fetch_optional(pool)
    .await
    .map_err(|e| internal("org ref probe", e))?;

    let cas_key = cas_storage_key(&digest)?;
    if existing.is_none() {
        assert_storage_quota(db, org_id, data.len() as i64).await?;
    }
    let put_result = storage
        .put_bytes(&cas_key, data, Some(&digest))
        .await
        .map_err(|e| internal("cas put bytes", e))?;
    let put = BlobPut {
        digest: put_result.digest,
        size: put_result.size as i64,
        deduped: put_result.deduped,
    };
    commit_put_with_cleanup(db, storage, org_id, repository_id, &put, media_type, kind, scope).await
}

/// Store a streamed payload and create a blob ref (`storeBlobStreamWithRef`).
#[allow(clippy::too_many_arguments)]
pub async fn store_blob_stream_with_ref(
    db: &Db,
    storage: &dyn BlobStore,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    stream: ByteStream,
    expected_digest: Option<&str>,
    media_type: Option<&str>,
    kind: &str,
    scope: &str,
) -> DataResult<StoredBlob> {
    let put = upload_blob_stream(storage, stream, expected_digest).await?;
    commit_put_with_cleanup(db, storage, org_id, repository_id, &put, media_type, kind, scope).await
}

/// Idempotent ref creation over an existing CAS blob (`ensureBlobRef`);
/// newly-created refs reactivate the blob and charge the org exactly once.
pub async fn ensure_blob_ref(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    r: &ServeBlobRefKey,
) -> DataResult<EnsuredBlobRef> {
    use crate::governance::quota::{
        adjust_storage_used_tx, assert_storage_quota_row_allows, lock_org_quota_tx,
        org_already_references_digest_tx,
    };
    let mut tx = db.pool().begin().await.map_err(|e| internal("ensure tx", e))?;
    lock_digest_tx(&mut tx, &r.digest).await?;
    let blob: Option<(i64,)> =
        sqlx::query_as("SELECT size_bytes FROM blobs WHERE digest = $1 LIMIT 1")
            .bind(&r.digest)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| internal("ensure select", e))?;
    let Some((size,)) = blob else {
        return Err(Errors::blob_unknown(Some(serde_json::json!({ "digest": r.digest }))));
    };

    let quota = lock_org_quota_tx(&mut *tx, org_id).await?;
    let charge_org = !org_already_references_digest_tx(&mut *tx, org_id, &r.digest).await?;
    if charge_org {
        assert_storage_quota_row_allows(quota, size)?;
    }

    let (ref_id, created) = insert_blob_ref_tx(&mut tx, repository_id, r).await?;
    if !created {
        tx.commit().await.map_err(|e| internal("ensure commit", e))?;
        return Ok(EnsuredBlobRef {
            digest: r.digest.clone(),
            size,
            ref_created: false,
            blob_ref_id: ref_id.to_string(),
        });
    }
    sqlx::query(
        "UPDATE blobs SET ref_count = ref_count + 1, state = 'active', pending_since = NULL, \
         updated_at = now() WHERE digest = $1",
    )
    .bind(&r.digest)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal("ensure bump", e))?;
    if charge_org {
        adjust_storage_used_tx(&mut *tx, org_id, size).await?;
    }
    tx.commit().await.map_err(|e| internal("ensure commit", e))?;
    Ok(EnsuredBlobRef {
        digest: r.digest.clone(),
        size,
        ref_created: true,
        blob_ref_id: ref_id.to_string(),
    })
}

/// True when the `(repository, [kind], scope, digest)` ref exists
/// (`blobRefExists`).
pub async fn blob_ref_exists(
    db: &Db,
    repository_id: uuid::Uuid,
    digest: &str,
    kind: Option<&str>,
    scope: &str,
) -> DataResult<bool> {
    let row: Option<(uuid::Uuid,)> = if let Some(kind) = kind {
        sqlx::query_as(
            "SELECT id FROM blob_refs WHERE repository_id = $1 AND digest = $2 AND kind = $3 AND scope = $4 LIMIT 1",
        )
        .bind(repository_id)
        .bind(digest)
        .bind(kind)
        .bind(scope)
        .fetch_optional(db.pool())
        .await
    } else {
        sqlx::query_as(
            "SELECT id FROM blob_refs WHERE repository_id = $1 AND digest = $2 AND scope = $3 LIMIT 1",
        )
        .bind(repository_id)
        .bind(digest)
        .bind(scope)
        .fetch_optional(db.pool())
        .await
    }
    .map_err(|e| internal("blob ref exists", e))?;
    Ok(row.is_some())
}

/// Ref info projection joined off `blobs` (`getBlobRef`, info-only).
pub async fn get_blob_ref_info(
    db: &Db,
    repository_id: uuid::Uuid,
    r: &ServeBlobRefKey,
) -> DataResult<Option<registry::BlobRefInfo>> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT br.digest, br.kind, br.scope, b.size_bytes \
         FROM blob_refs br INNER JOIN blobs b ON b.digest = br.digest \
         WHERE br.repository_id = $1 AND br.digest = $2 AND br.kind = $3 AND br.scope = $4 LIMIT 1",
    )
    .bind(repository_id)
    .bind(&r.digest)
    .bind(&r.kind)
    .bind(&r.scope)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("blob ref info", e))?;
    Ok(row.map(|(digest, kind, scope, size_bytes)| registry::BlobRefInfo {
        digest,
        kind,
        scope,
        size_bytes,
    }))
}

/// Delete one repo's ref for a digest, refunding org storage when the org no
/// longer references it, then best-effort GC of the unreferenced CAS object
/// (`releaseBlobRef`). Transaction rollback keeps DB consistency; the CAS blob
/// is intentionally NOT reclaimed after a rollback.
pub async fn release_blob_ref(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    r: &ServeBlobRefKey,
    storage: &dyn BlobStore,
    gc_grace_seconds: i64,
) -> DataResult<()> {
    use crate::governance::quota::{adjust_storage_used_tx, org_already_references_digest_tx};
    let outcome: DataResult<bool> = async {
        let mut tx = db.pool().begin().await.map_err(|e| internal("release tx", e))?;
        lock_digest_tx(&mut tx, &r.digest).await?;
        let deleted: Vec<(uuid::Uuid,)> = sqlx::query_as(
            "DELETE FROM blob_refs WHERE digest = $1 AND kind = $2 AND repository_id = $3 \
             AND scope = $4 RETURNING id",
        )
        .bind(&r.digest)
        .bind(&r.kind)
        .bind(repository_id)
        .bind(&r.scope)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| internal("release delete", e))?;
        if deleted.is_empty() {
            tx.commit().await.map_err(|e| internal("release commit", e))?;
            return Ok(false);
        }
        let b: Option<(i32, i64)> =
            sqlx::query_as("SELECT ref_count, size_bytes FROM blobs WHERE digest = $1 LIMIT 1")
                .bind(&r.digest)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| internal("release select", e))?;
        if let Some((_ref_count, size)) = b
            && !org_already_references_digest_tx(&mut *tx, org_id, &r.digest).await?
        {
            adjust_storage_used_tx(&mut *tx, org_id, -size).await?;
        }
        tx.commit().await.map_err(|e| internal("release commit", e))?;
        Ok(true)
    }
    .await;

    match outcome {
        Ok(true) => {
            delete_unreferenced_cas_blob(db, storage, &r.digest, gc_grace_seconds).await;
            Ok(())
        }
        Ok(false) => Ok(()),
        Err(err) => {
            // Rolled-back tx: DB consistency holds; surface instead of swallow
            // so a recurring failure cannot silently orphan the ref + charge.
            tracing::warn!(
                digest = %r.digest,
                kind = %r.kind,
                scope = %r.scope,
                error = %err,
                "releaseBlobRef failed; blob ref/quota may be orphaned"
            );
            Err(err)
        }
    }
}

/// Release every ref a repository holds on a digest inside the caller's
/// transaction (`releaseRepoDigestTx`), refunding org usage; returns the digest
/// when its global ref count dropped to ≤ 0 (caller decides CAS GC).
pub async fn release_repo_digest_tx(
    conn: &mut PgConnection,
    repository_id: uuid::Uuid,
    org_id: uuid::Uuid,
    digest: &str,
) -> DataResult<Option<String>> {
    use crate::governance::quota::{adjust_storage_used_tx, org_already_references_digest_tx};
    lock_digest_tx(&mut *conn, digest).await?;
    let deleted: Vec<(uuid::Uuid,)> = sqlx::query_as(
        "DELETE FROM blob_refs WHERE repository_id = $1 AND digest = $2 RETURNING id",
    )
    .bind(repository_id)
    .bind(digest)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| internal("repo release delete", e))?;
    if deleted.is_empty() {
        return Ok(None);
    }
    let b: Option<(i32, i64)> =
        sqlx::query_as("SELECT ref_count, size_bytes FROM blobs WHERE digest = $1 LIMIT 1")
            .bind(digest)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| internal("repo release select", e))?;
    let Some((ref_count, size)) = b else { return Ok(None) };
    if !org_already_references_digest_tx(&mut *conn, org_id, digest).await? {
        adjust_storage_used_tx(&mut *conn, org_id, -size).await?;
    }
    Ok((ref_count <= 0).then(|| digest.to_owned()))
}

// ---- staging-key ops (REGISTRY_DATA_V1 content.staging) ---------------------

pub(crate) async fn staging_put_key(
    storage: &dyn BlobStore,
    key: &str,
    data: Bytes,
) -> DataResult<()> {
    storage.put_bytes(key, data, None).await.map(|_| ()).map_err(|e| internal("staging put", e))
}

pub(crate) async fn staging_put_key_stream(
    storage: &dyn BlobStore,
    key: &str,
    stream: ByteStream,
) -> DataResult<()> {
    storage
        .put_stream(key, registry_stream_into_aws(stream), None)
        .await
        .map(|_| ())
        .map_err(|e| internal("staging put stream", e))
}

pub(crate) async fn staging_read_key(storage: &dyn BlobStore, key: &str) -> DataResult<ByteStream> {
    let stream = storage.get_stream(key);
    Ok(storage_stream_into_registry(stream))
}

pub(crate) async fn staging_bytes_at_key(storage: &dyn BlobStore, key: &str) -> DataResult<Bytes> {
    storage.get_bytes(key).await.map_err(|e| internal("staging read", e))
}

pub(crate) async fn staging_stat_key(
    storage: &dyn BlobStore,
    key: &str,
) -> DataResult<Option<StagedBlobStat>> {
    let stat: Option<BlobStat> =
        storage.stat(key).await.map_err(|e| internal("staging stat", e))?;
    Ok(stat.map(|s| StagedBlobStat { size: s.size, etag: s.etag }))
}

pub(crate) async fn staging_delete_key(storage: &dyn BlobStore, key: &str) -> DataResult<()> {
    storage.delete(key).await.map_err(|e| internal("staging delete", e))
}
