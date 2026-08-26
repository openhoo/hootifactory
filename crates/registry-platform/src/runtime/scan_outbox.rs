//! Scan-intent outbox — port of
//! `packages/registry-platform/src/runtime/scan-outbox.ts`.
//!
//! Idempotency boundary for (org, repo, digest): re-publishing the same digest
//! re-triggers a scan rather than creating duplicates. The conflict-update is
//! guarded by `status <> 'processing'` — a row owned by a live worker must not
//! be clobbered back to pending (duplicate scans, orphaned claims).

use db::{Db, TelemetryContextCarrier};
use hooti_core::{Errors, RegistryError};
use registry::{EnqueueScanInput, ResolvedRepo as SeamRepo};

fn internal(context: &'static str, err: impl std::fmt::Display) -> RegistryError {
    tracing::error!(context, error = %err, "scan-outbox failure");
    RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("{context} failed"),
    )
}

/// SQL fragment of the reset guard (`scanOutboxResetGuard`) — exported so the
/// claim/terminal paths in the worker reuse the identical predicate.
pub const SCAN_OUTBOX_RESET_GUARD_SQL: &str = "scan_outbox.status <> 'processing'";

/// Full upsert SQL shared by executor-generic callers.
const UPSERT_ARTIFACT_SQL: &str = "INSERT INTO artifacts \
     (org_id, repository_id, digest, media_type, name, version, state) \
     VALUES ($1, $2, $3, $4, $5, $6, 'pending') \
     ON CONFLICT (org_id, repository_id, digest) DO UPDATE SET \
         name = EXCLUDED.name, version = EXCLUDED.version, state = 'pending', updated_at = now() \
     RETURNING id";

const UPSERT_OUTBOX_SQL: &str = "INSERT INTO scan_outbox \
     (artifact_id, status, attempts, next_attempt_at, locked_at, last_error, telemetry) \
     VALUES ($1, 'pending', 0, now(), NULL, NULL, $2) \
     ON CONFLICT (artifact_id) DO UPDATE SET \
         status = 'pending', next_attempt_at = now(), locked_at = NULL, last_error = NULL, \
         telemetry = EXCLUDED.telemetry, updated_at = now() \
     WHERE scan_outbox.status <> 'processing'";

async fn upsert(
    db: &Db,
    repo: &SeamRepo,
    input: &EnqueueScanInput,
    telemetry: Option<&TelemetryContextCarrier>,
) -> Result<Option<uuid::Uuid>, RegistryError> {
    // Defense-in-depth (#308): the canonical "sha256:<64-hex>" shape is an
    // invariant of this enqueue boundary; malformed digests never reach rows.
    let digest = hooti_core::assert_digest(&input.digest).map_err(|e| {
        Errors::digest_invalid(Some(serde_json::json!({ "reason": e.to_string() })))
    })?;

    let org_id = uuid::Uuid::parse_str(&repo.org_id).map_err(|_| Errors::name_invalid(None))?;
    let repository_id = uuid::Uuid::parse_str(&repo.id).map_err(|_| Errors::name_invalid(None))?;

    let mut tx = db.pool().begin().await.map_err(|e| internal("outbox tx", e))?;

    let artifact_id: uuid::Uuid = sqlx::query_scalar(UPSERT_ARTIFACT_SQL)
        .bind(org_id)
        .bind(repository_id)
        .bind(digest.as_str())
        .bind(&input.media_type)
        .bind(&input.name)
        .bind(&input.version)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| internal("artifact upsert", e))?;
    sqlx::query(UPSERT_OUTBOX_SQL)
        .bind(artifact_id)
        .bind(serde_json::to_value(telemetry).unwrap_or(serde_json::Value::Null))
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("outbox upsert", e))?;
    tx.commit().await.map_err(|e| internal("outbox commit", e))?;
    Ok(Some(artifact_id))
}

/// Record the artifact + its single scan_outbox row
/// (`recordArtifactScanOutbox`). Not gated by scanner-enabled — callers decide.
/// The telemetry carrier stamps publish-time trace/requestId/correlationId on
/// the row (issue #341); pass the capture seam's output or `None` in tests.
pub async fn record_artifact_scan_outbox(
    db: &Db,
    repo: &SeamRepo,
    input: &EnqueueScanInput,
    telemetry: Option<&TelemetryContextCarrier>,
) -> Result<uuid::Uuid, RegistryError> {
    upsert(db, repo, input, telemetry)
        .await?
        .ok_or_else(|| internal("scan outbox", "artifact upsert returned no row"))
}

/// Transaction-bound variant for flows that atomically publish + enqueue
/// (`upsertAssetWithOptionalScan` / version-commit tails).
pub async fn record_artifact_scan_outbox_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    input: &EnqueueScanInput,
    telemetry: Option<&TelemetryContextCarrier>,
) -> Result<uuid::Uuid, RegistryError> {
    let digest = hooti_core::assert_digest(&input.digest).map_err(|e| {
        Errors::digest_invalid(Some(serde_json::json!({ "reason": e.to_string() })))
    })?;

    let artifact_id: uuid::Uuid = sqlx::query_scalar(UPSERT_ARTIFACT_SQL)
        .bind(org_id)
        .bind(repository_id)
        .bind(digest.as_str())
        .bind(&input.media_type)
        .bind(&input.name)
        .bind(&input.version)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| internal("artifact upsert", e))?;
    sqlx::query(UPSERT_OUTBOX_SQL)
        .bind(artifact_id)
        .bind(serde_json::to_value(telemetry).unwrap_or(serde_json::Value::Null))
        .execute(&mut **tx)
        .await
        .map_err(|e| internal("outbox upsert", e))?;
    Ok(artifact_id)
}
