//! Org-quota locking and usage adjustment — port of
//! `packages/registry-platform/src/governance/quota.ts`.
//!
//! The org-level quota row is protected by the `quotas_org_uq` partial unique
//! index (`(org_id) WHERE repository_id IS NULL`), so the org-level lookup is
//! exactly `org_id = $1 AND repository_id IS NULL`. Locking it with
//! `SELECT … FOR UPDATE` inside the caller's transaction serializes quota
//! check + usage update for concurrent uploads.

use db::Db;
use hooti_core::Errors;
use sqlx::PgPool;

/// Locked org-quota snapshot (`lockOrgQuotaTx` projection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub used: i64,
    pub max: Option<i64>,
    pub used_artifacts: i64,
    pub max_artifacts: Option<i64>,
}

type QuotaResult<T> = Result<T, hooti_core::RegistryError>;

fn internal(err: impl std::fmt::Display) -> hooti_core::RegistryError {
    hooti_core::RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("quota operation failed: {err}"),
    )
}

/// Lock the org quota row inside a transaction so quota check + usage update
/// is serialized for concurrent uploads (`lockOrgQuotaTx`). `None` when no
/// org-level row exists (unlimited by default).
pub async fn lock_org_quota_tx<'e, E>(
    executor: E,
    org_id: uuid::Uuid,
) -> QuotaResult<Option<QuotaSnapshot>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row: Option<(i64, Option<i64>, i64, Option<i64>)> = sqlx::query_as(
        "SELECT used_storage_bytes, max_storage_bytes, used_artifacts, max_artifacts \
             FROM quotas WHERE org_id = $1 AND repository_id IS NULL FOR UPDATE LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(executor)
    .await
    .map_err(internal)?;
    Ok(row.map(|(used, max, used_artifacts, max_artifacts)| QuotaSnapshot {
        used,
        max,
        used_artifacts,
        max_artifacts,
    }))
}

/// `assertStorageQuotaRowAllows` — pure quota math over a locked snapshot.
pub fn assert_storage_quota_row_allows(
    q: Option<QuotaSnapshot>,
    add_bytes: i64,
) -> QuotaResult<()> {
    if let Some(q) = q
        && let Some(max) = q.max
        && q.used + add_bytes > max
    {
        return Err(Errors::quota_exceeded(Some(
            serde_json::json!({ "max": max, "used": q.used, "requested": add_bytes }),
        )));
    }
    Ok(())
}

/// `assertArtifactQuotaRowAllows` — pure artifact-counter math.
pub fn assert_artifact_quota_row_allows(
    q: Option<QuotaSnapshot>,
    add_artifacts: i64,
) -> QuotaResult<()> {
    if let Some(q) = q
        && let Some(max_artifacts) = q.max_artifacts
        && q.used_artifacts + add_artifacts > max_artifacts
    {
        return Err(Errors::quota_exceeded(Some(serde_json::json!({
            "maxArtifacts": max_artifacts,
            "usedArtifacts": q.used_artifacts,
            "requestedArtifacts": add_artifacts,
        }))));
    }
    Ok(())
}

/// Non-locking read-only quota probe outside any transaction
/// (`assertStorageQuota`).
pub async fn assert_storage_quota(db: &Db, org_id: uuid::Uuid, add_bytes: i64) -> QuotaResult<()> {
    let pool: &PgPool = db.pool();
    let row: Option<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT used_storage_bytes, max_storage_bytes FROM quotas \
             WHERE org_id = $1 AND repository_id IS NULL LIMIT 1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(internal)?;
    let snapshot =
        row.map(|(used, max)| QuotaSnapshot { used, max, used_artifacts: 0, max_artifacts: None });
    assert_storage_quota_row_allows(snapshot, add_bytes)
}

/// True when ANY repo of the org already references the digest
/// (`orgAlreadyReferencesDigestTx`) — the dedup guard behind org-level storage
/// charging.
pub async fn org_already_references_digest_tx<'e, E>(
    executor: E,
    org_id: uuid::Uuid,
    digest: &str,
) -> QuotaResult<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT br.id FROM blob_refs br \
         INNER JOIN repositories r ON r.id = br.repository_id \
         WHERE r.org_id = $1 AND br.digest = $2 LIMIT 1",
    )
    .bind(org_id)
    .bind(digest)
    .fetch_optional(executor)
    .await
    .map_err(internal)?;
    Ok(row.is_some())
}

/// `adjustStorageUsedTx` — clamped at zero so transient over-release cannot
/// drive the counter negative.
pub async fn adjust_storage_used_tx<'e, E>(
    executor: E,
    org_id: uuid::Uuid,
    delta: i64,
) -> QuotaResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE quotas SET used_storage_bytes = GREATEST(0, used_storage_bytes + $2), \
         updated_at = now() WHERE org_id = $1 AND repository_id IS NULL",
    )
    .bind(org_id)
    .bind(delta)
    .execute(executor)
    .await
    .map_err(internal)?;
    Ok(())
}

/// `adjustArtifactsUsedTx` — same clamp semantics for the artifact counter.
pub async fn adjust_artifacts_used_tx<'e, E>(
    executor: E,
    org_id: uuid::Uuid,
    delta: i64,
) -> QuotaResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE quotas SET used_artifacts = GREATEST(0, used_artifacts + $2), \
         updated_at = now() WHERE org_id = $1 AND repository_id IS NULL",
    )
    .bind(org_id)
    .bind(delta)
    .execute(executor)
    .await
    .map_err(internal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn snap(used: i64, max: Option<i64>, used_a: i64, max_a: Option<i64>) -> Option<QuotaSnapshot> {
        Some(QuotaSnapshot { used, max, used_artifacts: used_a, max_artifacts: max_a })
    }

    // Parity: quota.test.ts — unlimited rows never reject.
    #[test]
    fn no_row_or_null_max_never_rejects() {
        assert!(assert_storage_quota_row_allows(None, i64::MAX).is_ok());
        assert!(assert_storage_quota_row_allows(snap(i64::MAX - 1, None, 0, None), 1_000).is_ok());
        assert!(assert_artifact_quota_row_allows(None, 5).is_ok());
    }

    // Storage math: used + requested > max rejects with detail payload.
    #[test]
    fn storage_overage_rejects_with_detail() {
        let err = assert_storage_quota_row_allows(snap(90, Some(100), 0, None), 11).unwrap_err();
        assert_eq!(err.status, http::StatusCode::FORBIDDEN);
        assert_eq!(err.code.as_str(), "DENIED");
        assert_eq!(
            err.detail.as_ref().and_then(|d| d.get("max")).cloned(),
            Some(serde_json::json!(100))
        );

        // Exactly at the limit still passes.
        assert!(assert_storage_quota_row_allows(snap(90, Some(100), 0, None), 10).is_ok());
    }

    // Artifact counter math mirrors storage semantics.
    #[test]
    fn artifact_overage_rejects_at_boundary() {
        assert!(assert_artifact_quota_row_allows(snap(0, None, 9, Some(10)), 1).is_ok());
        let err = assert_artifact_quota_row_allows(snap(0, None, 9, Some(10)), 2).unwrap_err();
        assert_eq!(
            err.detail.as_ref().and_then(|d| d.get("requestedArtifacts")).cloned(),
            Some(serde_json::json!(2))
        );
    }
}
