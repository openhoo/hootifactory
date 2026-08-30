//! Resumable content upload sessions — port of
//! `packages/registry-platform/src/content/upload-sessions.ts`.
//!
//! State machine (`upload_state`): `open → committed | aborted`; the reaper
//! additionally sweeps terminal rows (`aborted|committed|closed`) for staged
//! storage cleanup. Chunks stream to per-offset staging keys recorded in the
//! session row's `multipart` jsonb (`{"chunks":[{"key":…}]}`), so abort/reap
//! can delete base object + every chunk.
//!
//! Reaper phases (TS verbatim):
//! 1. DB-only flip of expired `open` rows to `aborted` — one statement, no S3
//!    I/O under row locks;
//! 2. post-commit: delete staged objects OUTSIDE any transaction, then drop
//!    only rows whose cleanup fully succeeded (failed deletes retry next reap).

use chrono::{DateTime, Utc};
use db::{Db, UploadState};
use hooti_core::Errors;
use registry::{
    ByteStream, ChunkedCompletion, StoredBlob, UploadSession as SeamUploadSession,
    UploadSessionCreate, UploadSessionState,
};
use storage::BlobStore;

use super::blobs::{commit_uploaded_blob_ref_tx, internal, registry_stream_into_aws};

pub type DataResult<T> = Result<T, hooti_core::RegistryError>;

/// One staged chunk entry in the session's `multipart` payload.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ChunkEntry {
    key: String,
}

fn parse_chunk_keys(multipart: Option<&str>) -> Vec<String> {
    let Some(raw) = multipart else { return vec![] };
    #[derive(serde::Deserialize)]
    struct ChunkList {
        #[serde(default)]
        chunks: Option<Vec<ChunkEntry>>,
    }
    match serde_json::from_str::<ChunkList>(raw) {
        Ok(list) => list.chunks.unwrap_or_default().into_iter().map(|c| c.key).collect(),
        Err(_) => vec![],
    }
}

fn chunk_key_for(storage_key: &str, offset_bytes: i64) -> String {
    format!("{storage_key}/chunk-{offset_bytes}")
}

pub(crate) fn seam_upload_session(r: db::UploadSessionRow) -> DataResult<SeamUploadSession> {
    // The seam models open/completed/aborted; both terminal DB states
    // (`closed` and `committed`) read back as completed.
    let state = match r.state {
        UploadState::Open => UploadSessionState::Open,
        UploadState::Committed | UploadState::Closed => UploadSessionState::Completed,
        UploadState::Aborted => UploadSessionState::Aborted,
    };
    Ok(SeamUploadSession {
        uuid: r.id.to_string(),
        scope: r.scope,
        storage_key: r.storage_key,
        offset_bytes: r.offset_bytes,
        state,
        multipart: r.multipart,
        expires_at: r.expires_at,
        created_at: r.created_at,
        updated_at: r.updated_at,
    })
}

// ---- CRUD -------------------------------------------------------------------

/// Insert a fresh open session (`createContentUploadSession`).
pub async fn create_upload_session(
    db: &Db,
    repository_id: uuid::Uuid,
    input: UploadSessionCreate,
) -> DataResult<()> {
    let id = uuid::Uuid::parse_str(&input.id).map_err(|_| Errors::name_invalid(None))?;
    sqlx::query(
        "INSERT INTO upload_sessions \
             (id, repository_id, scope, storage_key, offset_bytes, state, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'open', $6)",
    )
    .bind(id)
    .bind(repository_id)
    .bind(&input.scope)
    .bind(&input.storage_key)
    .bind(input.offset_bytes)
    .bind(input.expires_at)
    .execute(db.pool())
    .await
    .map_err(|e| internal("upload session create", e))?;
    Ok(())
}

/// Load a session regardless of state, scoped to repo+scope
/// (`loadContentUploadSession`). `None` when unknown.
pub async fn load_upload_session(
    db: &Db,
    repository_id: uuid::Uuid,
    scope: &str,
    session_id: &str,
) -> DataResult<Option<SeamUploadSession>> {
    let uuid = uuid::Uuid::parse_str(session_id).map_err(|_| Errors::name_invalid(None))?;
    let row: Option<db::UploadSessionRow> = sqlx::query_as(
        "SELECT * FROM upload_sessions WHERE id = $1 AND repository_id = $2 AND scope = $3 LIMIT 1",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("upload session load", e))?;
    row.map(seam_upload_session).transpose()
}

/// Staged-bytes budget assert under the org quota lock
/// (`assertStagingBudget`): other open sessions' offsets plus this session's
/// next offset must fit BOTH the platform staged budget and the org quota.
async fn assert_staging_budget(
    conn: &mut sqlx::PgConnection,
    org_id: uuid::Uuid,
    exclude_uuid: uuid::Uuid,
    next_offset_bytes: i64,
    max_staged_bytes: u64,
) -> DataResult<()> {
    use crate::governance::quota::{assert_storage_quota_row_allows, lock_org_quota_tx};
    let quota = lock_org_quota_tx(&mut *conn, org_id).await?;
    let others: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(us.offset_bytes)::bigint, 0) FROM upload_sessions us \
         INNER JOIN repositories r ON r.id = us.repository_id \
         WHERE r.org_id = $1 AND us.state = 'open' AND us.id <> $2",
    )
    .bind(org_id)
    .bind(exclude_uuid)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| internal("staging sum", e))?;
    let next_staged = others.0 + next_offset_bytes;
    if next_staged > max_staged_bytes as i64 {
        return Err(Errors::quota_exceeded(Some(serde_json::json!({
            "maxStagedUploadBytes": max_staged_bytes,
            "stagedBytes": others.0,
            "requestedStagedBytes": next_offset_bytes,
        }))));
    }
    assert_storage_quota_row_allows(quota, next_staged)?;
    Ok(())
}

fn upload_unknown(session_id: &str) -> hooti_core::RegistryError {
    Errors::blob_upload_unknown(Some(serde_json::json!({ "uuid": session_id })))
}

/// Append a chunk under the session row lock: staging-budget assert, streamed
/// staged write at the offset-derived chunk key, then `updateOpen`
/// (PATCH-upload path). Returns the new offset.
#[allow(clippy::too_many_arguments)]
pub async fn upload_session_resume(
    db: &Db,
    storage: &dyn BlobStore,
    repository_id: uuid::Uuid,
    org_id: uuid::Uuid,
    scope: &str,
    session_id: &str,
    next_offset_bytes: i64,
    max_staged_bytes: u64,
    stream: ByteStream,
) -> DataResult<i64> {
    let uuid = uuid::Uuid::parse_str(session_id).map_err(|_| Errors::name_invalid(None))?;
    let mut tx = db.pool().begin().await.map_err(|e| internal("resume tx", e))?;

    let row: Option<db::UploadSessionRow> = sqlx::query_as(
        "SELECT * FROM upload_sessions \
         WHERE id = $1 AND repository_id = $2 AND scope = $3 FOR UPDATE LIMIT 1",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("resume load", e))?;
    let Some(row) = row else { return Err(upload_unknown(session_id)) };
    if row.state != UploadState::Open {
        return Err(upload_unknown(session_id));
    }

    assert_staging_budget(&mut tx, org_id, uuid, next_offset_bytes, max_staged_bytes).await?;

    let key = chunk_key_for(&row.storage_key, row.offset_bytes);
    storage
        .put_stream(&key, registry_stream_into_aws(stream), None)
        .await
        .map_err(|e| internal("resume chunk put", e))?;

    // Record the chunk in the multipart jsonb and advance the offset atomically
    // (updateOpen semantics: only an `open` row moves).
    let mut chunks = parse_chunk_keys(row.multipart.as_deref());
    chunks.push(key);
    let multipart_json = serde_json::json!({ "chunks":
        chunks.into_iter().map(|k| serde_json::json!({ "key": k })).collect::<Vec<_>>()
    })
    .to_string();
    let updated = sqlx::query(
        "UPDATE upload_sessions SET offset_bytes = $4, multipart = $5, updated_at = now() \
         WHERE id = $1 AND repository_id = $2 AND scope = $3 AND state = 'open'",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .bind(next_offset_bytes)
    .bind(&multipart_json)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal("resume update", e))?;
    if updated.rows_affected() == 0 {
        return Err(upload_unknown(session_id));
    }

    tx.commit().await.map_err(|e| internal("resume commit", e))?;
    Ok(next_offset_bytes)
}

/// Finalize a chunked session under its row lock
/// (`upload_session_complete_chunked`): either commit an uploaded blob ref
/// ([`ChunkedCompletion::Uploaded`]) or just record the finalized offset for a
/// zero-body PUT ([`ChunkedCompletion::FinalizeOffset`]). Returns `Some(stored)`
/// only for the uploaded-blob completion.
pub async fn upload_session_complete_chunked(
    db: &Db,
    storage: &dyn BlobStore,
    repository_id: uuid::Uuid,
    org_id: uuid::Uuid,
    scope: &str,
    session_id: &str,
    completion: ChunkedCompletion,
) -> DataResult<Option<StoredBlob>> {
    let uuid = uuid::Uuid::parse_str(session_id).map_err(|_| Errors::name_invalid(None))?;
    let mut tx = db.pool().begin().await.map_err(|e| internal("complete tx", e))?;
    let row: Option<db::UploadSessionRow> = sqlx::query_as(
        "SELECT * FROM upload_sessions \
         WHERE id = $1 AND repository_id = $2 AND scope = $3 FOR UPDATE LIMIT 1",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("complete load", e))?;
    let Some(row) = row else { return Err(upload_unknown(session_id)) };
    if row.state != UploadState::Open {
        return Err(upload_unknown(session_id));
    }

    if let ChunkedCompletion::Uploaded { expected_offset_bytes, expected_multipart, .. } =
        &completion
        && (row.offset_bytes != *expected_offset_bytes
            || row.multipart.as_deref() != expected_multipart.as_deref())
    {
        return Err(Errors::blob_upload_invalid(Some(serde_json::json!({
            "reason": "upload session changed while finalizing",
            "expectedOffset": expected_offset_bytes,
            "actualOffset": row.offset_bytes,
        }))));
    }

    let stored = match &completion {
        ChunkedCompletion::Uploaded { put, media_type, kind, blob_scope, .. } => Some(
            commit_uploaded_blob_ref_tx(
                &mut tx,
                storage,
                org_id,
                repository_id,
                put,
                media_type.as_deref(),
                kind,
                blob_scope,
            )
            .await?,
        ),
        ChunkedCompletion::FinalizeOffset { .. } => None,
    };

    let final_offset = match completion {
        ChunkedCompletion::Uploaded { put, .. } => put.size,
        ChunkedCompletion::FinalizeOffset { offset_bytes } => offset_bytes,
    };
    let updated = sqlx::query(
        "UPDATE upload_sessions SET state = 'committed', offset_bytes = $4, updated_at = now() \
         WHERE id = $1 AND repository_id = $2 AND scope = $3 AND state = 'open'",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .bind(final_offset)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal("complete update", e))?;
    if updated.rows_affected() == 0 {
        return Err(upload_unknown(session_id));
    }
    tx.commit().await.map_err(|e| internal("complete commit", e))?;
    Ok(stored)
}

/// Flip an open session to aborted scoped to repo+scope
/// (`markContentUploadSessionAborted`); staged-storage cleanup defers to the
/// reaper exactly like TS.
pub async fn mark_upload_session_aborted(
    db: &Db,
    repository_id: uuid::Uuid,
    scope: &str,
    session_id: &str,
) -> DataResult<()> {
    let uuid = uuid::Uuid::parse_str(session_id).map_err(|_| Errors::name_invalid(None))?;
    sqlx::query(
        "UPDATE upload_sessions SET state = 'aborted', updated_at = now() \
         WHERE id = $1 AND repository_id = $2 AND scope = $3 AND state = 'open'",
    )
    .bind(uuid)
    .bind(repository_id)
    .bind(scope)
    .execute(db.pool())
    .await
    .map_err(|e| internal("abort", e))?;
    Ok(())
}

// ---- reaper -----------------------------------------------------------------

/// Delete a session's staged objects (base key + multipart chunks); true only
/// when EVERY delete succeeded, so callers defer dropping the row until staged
/// bytes are actually gone (`deleteContentUploadSessionStorage`).
async fn delete_upload_session_storage(
    storage: &dyn BlobStore,
    storage_key: &str,
    multipart: Option<&str>,
) -> bool {
    let mut keys = vec![storage_key.to_owned()];
    keys.extend(parse_chunk_keys(multipart));
    let results = futures::future::join_all(keys.iter().map(|key| async move {
        match storage.delete(key).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(storage_key = %key, error = %e, "upload session staging delete failed");
                false
            }
        }
    }))
    .await;
    results.into_iter().all(|ok| ok)
}

/// Reaper port of the raw CTEs (`reapExpiredContentUploadSessions`): phase 1
/// flips expired open sessions to `aborted` in ONE auto-committed statement
/// (`FOR UPDATE SKIP LOCKED`, no S3 I/O while locks are held); phase 2 deletes
/// staged objects outside any transaction and drops only fully-cleaned rows.
pub async fn reap_expired_content_upload_sessions(
    db: &Db,
    storage: &dyn BlobStore,
    limit: i64,
    now: DateTime<Utc>,
) -> DataResult<(u64, u64)> {
    let limit = limit.max(1);

    // Phase 1 (DB only).
    let aborted_rows: Vec<(uuid::Uuid,)> = sqlx::query_as(
        "WITH expired AS ( \
             SELECT id FROM upload_sessions \
              WHERE state = 'open' AND expires_at <= $2 \
              ORDER BY expires_at ASC LIMIT $1 \
              FOR UPDATE SKIP LOCKED \
         ) \
         UPDATE upload_sessions us SET state = 'aborted', updated_at = now() \
         FROM expired WHERE us.id = expired.id RETURNING us.id",
    )
    .bind(limit)
    .bind(now)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("reaper phase1", e))?;
    let aborted = aborted_rows.len() as u64;

    // Phase 2 (post-commit): terminal-state rows may still hold staged bytes.
    let candidates: Vec<(uuid::Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT id, storage_key, multipart FROM upload_sessions \
         WHERE state IN ('aborted', 'committed', 'closed') \
         ORDER BY updated_at ASC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("reaper candidates", e))?;

    let mut cleaned: u64 = 0;
    for (id, storage_key, multipart) in candidates {
        if !delete_upload_session_storage(storage, &storage_key, multipart.as_deref()).await {
            tracing::warn!(
                upload_session_id = %id,
                storage_key = %storage_key,
                "upload session staging cleanup failed; will retry on next reap"
            );
            continue;
        }
        let deleted = sqlx::query(
            "DELETE FROM upload_sessions WHERE id = $1 \
             AND state IN ('aborted', 'committed', 'closed')",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .map_err(|e| internal("reaper drop", e))?;
        cleaned += deleted.rows_affected();
    }
    Ok((aborted, cleaned))
}

/// Repos that hold a blob ref for `digest` — cross-repo mount evidence
/// (`listContentMountSources`).
pub async fn list_mount_sources(
    db: &Db,
    digest: &str,
) -> DataResult<Vec<(uuid::Uuid, uuid::Uuid, String, String, db::Visibility)>> {
    sqlx::query_as(
        "SELECT r.org_id, r.id, r.mount_path, br.scope, r.visibility FROM blob_refs br \
         INNER JOIN repositories r ON r.id = br.repository_id WHERE br.digest = $1",
    )
    .bind(digest)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("mount sources", e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const KEY: &str = "uploads/sess/base";

    #[test]
    fn chunk_keys_derive_from_offsets_deterministically() {
        assert_eq!(chunk_key_for(KEY, 0), format!("{KEY}/chunk-0"));
        assert_eq!(chunk_key_for(KEY, 1024), format!("{KEY}/chunk-1024"));
    }

    #[test]
    fn multipart_payload_roundtrips_and_tolerates_garbage() {
        let payload = serde_json::json!({ "chunks": [{ "key": "a" }, { "key": "b" }] }).to_string();
        assert_eq!(parse_chunk_keys(Some(&payload)), vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(parse_chunk_keys(None), Vec::<String>::new());
        assert_eq!(parse_chunk_keys(Some("not json")), Vec::<String>::new());
        // Malformed entries are dropped rather than failing the reap.
        assert_eq!(parse_chunk_keys(Some("{\"chunks\":[{}]}")), Vec::<String>::new());
    }

    #[test]
    fn seam_state_mapping_collapses_terminal_db_states() {
        let row = |state| db::UploadSessionRow {
            id: uuid::Uuid::nil(),
            repository_id: uuid::Uuid::nil(),
            scope: String::new(),
            storage_key: KEY.to_owned(),
            offset_bytes: 7,
            state,
            multipart: None,
            expires_at: Utc::now(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let s = seam_upload_session(row(UploadState::Committed)).unwrap();
        assert_eq!(s.state, UploadSessionState::Completed);
        assert_eq!(s.offset_bytes, 7);
        let s = seam_upload_session(row(UploadState::Aborted)).unwrap();
        assert_eq!(s.state, UploadSessionState::Aborted);
        let s = seam_upload_session(row(UploadState::Closed)).unwrap();
        assert_eq!(s.state, UploadSessionState::Completed);
        let s = seam_upload_session(row(UploadState::Open)).unwrap();
        assert_eq!(s.state, UploadSessionState::Open);
    }
}
