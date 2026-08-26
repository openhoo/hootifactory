//! Durable scan-result persistence under the claim fence — port of
//! `apps/scan-worker/src/scan-results.ts`.
//!
//! Statement-level claim fence shared by every durable scan write: a worker
//! may commit results, verdicts, skips, or failure records only while its
//! artifact's `scan_outbox` row is still `processing`. If a missed heartbeat
//! let the row be reclaimed and requeued, or a newer attempt already finalized
//! it, this predicate matches nothing and a stale worker's write becomes a
//! no-op — the same optimistic concurrency the terminal outbox write gets
//! from [`crate::scan_outbox_rows::CLAIMED_ATTEMPT_FILTER_SQL`], extended to
//! the pipeline's own writes.

/// The shared pg unique-key for the `scans` table so the success upsert and
/// the failure upsert stay byte-for-byte aligned (`SCAN_CONFLICT_TARGET`;
/// drift would break idempotency).
pub const SCAN_CONFLICT_TARGET_SQL: &str =
    "(artifact_id, blob_digest, scan_type, scanner, scanner_version, db_version)";

/// Fixed dedup provenance of the aggregate worker scan row
/// (`SCAN_DEDUP_FIELDS`).
pub const SCAN_DEDUP_SCAN_TYPE: &str = "vuln";
pub const SCAN_DEDUP_SCANNER: &str = "hootifactory-heuristic";
pub const SCAN_DEDUP_SCANNER_VERSION: &str = "1";
pub const SCAN_DEDUP_DB_VERSION: &str = "builtin";

/// The claim-fence predicate (`claimStillHeld`) with `$1` = artifact id.
pub const CLAIM_STILL_HELD_SQL: &str =
    "exists (select 1 from scan_outbox where artifact_id = $1 and status = 'processing')";

type SqlResult<T> = Result<T, crate::WorkerError>;

type PgQuery<'a> = sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments>;

/// Compose a statement whose SQL text is built from audited constants
/// (`AssertSqlSafe`): every fragment here is a crate-owned const or literal,
/// never user input; values ride through bind parameters.
fn sql_query(sql: String) -> PgQuery<'static> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
}

/// Typed-rows variant of [`sql_query`].
fn sql_query_as<T>(
    sql: String,
) -> sqlx::query::QueryAs<'static, sqlx::Postgres, T, sqlx::postgres::PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow>,
{
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
}

fn db_err(context: &str, e: impl std::fmt::Display) -> crate::WorkerError {
    crate::WorkerError(format!("{context}: {e}"))
}

/// Upsert the per-artifact scan row and replace its findings with `results`
/// (`persistScanResult`).
///
/// Upsert on the per-artifact key so retries replace that artifact's scan
/// result without coupling findings or lifecycle to another artifact that has
/// the same digest. Wrapped in a transaction so the scan-row upsert and the
/// findings delete+insert are atomic — a concurrent reclaim re-scan can't
/// observe the intermediate state where the scan row exists but findings are
/// missing or stale.
pub async fn persist_scan_result(
    database: &db::Db,
    artifact_id: uuid::Uuid,
    artifact_digest: &str,
    results: &[scan_core::NormalizedFinding],
    scanners_run: &[&str],
) -> SqlResult<()> {
    let _guard =
        tracing::info_span!("scan.persist_result", "artifact.id" = %artifact_id, "artifact.digest" = artifact_digest)
            .entered();
    let scanners_json = serde_json::json!({ "scanners": scanners_run });
    let mut tx = database.pool().begin().await.map_err(|e| db_err("persist tx begin", e))?;

    // Refresh the full attempt metadata on conflict: pg keeps insert-only
    // values otherwise, so a retry landing on an earlier failed/partial row
    // would keep that attempt's stale started_at and scanner provenance.
    // setWhere fences the overwrite to an attempt whose outbox claim is still held.
    let scan_row: Option<(uuid::Uuid,)> = sql_query_as(format!(
        "INSERT INTO scans \
             (artifact_id, blob_digest, scan_type, scanner, scanner_version, db_version, \
              status, sbom_native_json, started_at, finished_at) \
         VALUES ($1, $2, '{SCAN_DEDUP_SCAN_TYPE}'::scan_type, '{SCAN_DEDUP_SCANNER}', \
                 '{SCAN_DEDUP_SCANNER_VERSION}', '{SCAN_DEDUP_DB_VERSION}', \
                 'succeeded'::scan_status, $3, now(), now()) \
         ON CONFLICT {SCAN_CONFLICT_TARGET_SQL} DO UPDATE SET \
             status = 'succeeded'::scan_status, error = NULL, started_at = now(), \
             finished_at = now(), sbom_native_json = EXCLUDED.sbom_native_json \
         WHERE {CLAIM_STILL_HELD_SQL} \
         RETURNING id"
    ))
    .bind(artifact_id)
    .bind(artifact_digest)
    .bind(scanners_json)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| db_err("scan upsert", e))?;

    if let Some((scan_id,)) = scan_row {
        let _guard = tracing::info_span!("scan.persist_findings", "scan.id" = %scan_id).entered();
        // Idempotent: replace this artifact's findings on (re)scan.
        sqlx::query("DELETE FROM findings WHERE artifact_id = $1")
            .bind(artifact_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("findings delete", e))?;
        for finding in results {
            sql_query(
                "INSERT INTO findings \
                     (scan_id, artifact_id, \"type\", vuln_id, aliases, purl, package_name, \
                      package_version, severity, cvss_score, fixed_version, title, description, data) \
                 VALUES ($1, $2, $3::finding_type, $4, $5, $6, $7, $8, $9::severity, $10, $11, $12, $13, $14)"
                    .to_owned(),
            )
            .bind(scan_id)
            .bind(artifact_id)
            .bind(finding.r#type.as_str())
            .bind(finding.vuln_id.clone())
            .bind(finding.aliases.clone())
            .bind(finding.purl.clone())
            .bind(finding.package_name.clone())
            .bind(finding.package_version.clone())
            .bind(finding.severity.as_str())
            .bind(finding.cvss_score)
            .bind(finding.fixed_version.clone())
            .bind(finding.title.clone())
            .bind(finding.description.clone())
            .bind(finding.data.clone())
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("findings insert", e))?;
        }
    }

    tx.commit().await.map_err(|e| db_err("persist commit", e))?;
    Ok(())
}

/// Load the repository policy, evaluate it against `results`, and persist the
/// decision (`applyPolicyDecision`). The claim fence stops a stale attempt
/// from overwriting the verdict of whichever attempt owns the artifact now.
#[allow(clippy::too_many_arguments)]
pub async fn apply_policy_decision(
    database: &db::Db,
    artifact_id: uuid::Uuid,
    artifact_digest: &str,
    repository_name: &str,
    org_id: uuid::Uuid,
    results: &[scan_core::NormalizedFinding],
) -> SqlResult<scan_core::ArtifactState> {
    let policy = crate::scan_policy::load_policy(database, org_id, repository_name)
        .await
        .map_err(|e| db_err("policy load", e))?;
    let rules = policy.as_ref().map(crate::scan_policy::ScanPolicyRules::from_row);
    let evaluation = crate::scan_policy::evaluate_scan_policy(results, rules.as_ref());
    let decision = serde_json::json!({
        "highest": evaluation.highest.as_str(),
        "findings": results.len(),
        "mode": serde_json::to_value(evaluation.mode).unwrap_or_default(),
        "threshold": evaluation.threshold.as_str(),
        "reasons": serde_json::to_value(&evaluation.reasons).unwrap_or_default(),
    });
    sql_query(format!(
        "UPDATE artifacts SET state = $2::artifact_state, policy_decision = $3, updated_at = now() \
         WHERE id = $1 AND {CLAIM_STILL_HELD_SQL}"
    ))
    .bind(artifact_id)
    .bind(evaluation.state.as_str())
    .bind(decision)
    .execute(database.pool())
    .await
    .map_err(|e| db_err("policy decision write", e))?;
    tracing::info!(
        artifact_id = %artifact_id,
        digest = artifact_digest,
        repo = repository_name,
        state = evaluation.state.as_str(),
        findings = results.len(),
        highest = evaluation.highest.as_str(),
        "scan artifact completed"
    );
    Ok(evaluation.state)
}

/// Mark an artifact clean and skipped (no scannable payload) with the given
/// reason (`markSkippedClean`). Skips are verdicts too — same claim fence.
pub async fn mark_skipped_clean(
    database: &db::Db,
    artifact_id: uuid::Uuid,
    artifact_digest: &str,
    reason: &str,
) -> SqlResult<()> {
    observability::span::add_span_event(
        "scan.skipped",
        &[("scan.skip_reason", serde_json::Value::from(reason))],
    );
    sql_query(format!(
        "UPDATE artifacts SET state = 'clean'::artifact_state, \
             policy_decision = $2, updated_at = now() \
         WHERE id = $1 AND {CLAIM_STILL_HELD_SQL}"
    ))
    .bind(artifact_id)
    .bind(serde_json::json!({ "skipped": reason, "findings": 0 }))
    .execute(database.pool())
    .await
    .map_err(|e| db_err("skip write", e))?;
    tracing::info!(artifact_id = %artifact_id, digest = artifact_digest, reason, "scan artifact skipped");
    Ok(())
}

/// Record a durable failed-scan row for an artifact when the pipeline throws,
/// so a scan failure is observable (and recoverable on retry) instead of
/// silently leaving the artifact `pending` (`recordScanFailure`).
///
/// One atomic commit: the failed-scan upsert and the artifact failure decision
/// land together or not at all. Both writes carry the claim fence: once the
/// row left `processing` this stale failure record must not clobber the
/// current state. Missing artifacts are tolerated (no-op).
pub async fn record_scan_failure(
    database: &db::Db,
    artifact_id: uuid::Uuid,
    err_message: &str,
) -> SqlResult<()> {
    let _guard = tracing::info_span!("scan.record_failure", "artifact.id" = %artifact_id).entered();
    let message: String = err_message.chars().take(2000).collect();
    let mut tx = database.pool().begin().await.map_err(|e| db_err("failure tx begin", e))?;

    let artifact: Option<(uuid::Uuid, String)> =
        sqlx::query_as("SELECT id, digest FROM artifacts WHERE id = $1 LIMIT 1")
            .bind(artifact_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| db_err("artifact load", e))?;
    let Some((id, digest)) = artifact else { return Ok(()) };

    sql_query(format!(
        "INSERT INTO scans \
             (artifact_id, blob_digest, scan_type, scanner, scanner_version, db_version, \
              status, error, finished_at) \
         VALUES ($1, $2, '{SCAN_DEDUP_SCAN_TYPE}'::scan_type, '{SCAN_DEDUP_SCANNER}', \
                 '{SCAN_DEDUP_SCANNER_VERSION}', '{SCAN_DEDUP_DB_VERSION}', \
                 'failed'::scan_status, $3, now()) \
         ON CONFLICT {SCAN_CONFLICT_TARGET_SQL} DO UPDATE SET \
             status = 'failed'::scan_status, error = EXCLUDED.error, finished_at = EXCLUDED.finished_at \
         WHERE {CLAIM_STILL_HELD_SQL}"
    ))
    .bind(id)
    .bind(&digest)
    .bind(&message)
    .execute(&mut *tx)
    .await
    .map_err(|e| db_err("failed-scan upsert", e))?;

    sql_query(format!(
        "UPDATE artifacts SET policy_decision = $2, updated_at = now() \
         WHERE id = $1 AND {CLAIM_STILL_HELD_SQL}"
    ))
    .bind(id)
    .bind(serde_json::json!({
        "scanStatus": "failed",
        "error": message,
        "failedAt": chrono::Utc::now().to_rfc3339(),
    }))
    .execute(&mut *tx)
    .await
    .map_err(|e| db_err("failure decision write", e))?;

    tx.commit().await.map_err(|e| db_err("failure commit", e))?;
    tracing::warn!(artifact_id = %artifact_id, digest = %digest, error = %message, "scan failure recorded");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Parity: scan-results.test.ts SQL-shape assertions rendered via drizzle —
    // here the raw SQL consts are asserted directly (fence-text pins).
    #[test]
    fn conflict_target_covers_the_full_dedup_key() {
        assert_eq!(
            SCAN_CONFLICT_TARGET_SQL,
            "(artifact_id, blob_digest, scan_type, scanner, scanner_version, db_version)"
        );
    }

    #[test]
    fn dedup_fields_match_the_ts_constants() {
        assert_eq!(SCAN_DEDUP_SCAN_TYPE, "vuln");
        assert_eq!(SCAN_DEDUP_SCANNER, "hootifactory-heuristic");
        assert_eq!(SCAN_DEDUP_SCANNER_VERSION, "1");
        assert_eq!(SCAN_DEDUP_DB_VERSION, "builtin");
    }

    #[test]
    fn claim_fence_is_a_processing_only_correlated_exists() {
        assert_eq!(
            CLAIM_STILL_HELD_SQL,
            "exists (select 1 from scan_outbox where artifact_id = $1 and status = 'processing')"
        );
        assert!(CLAIM_STILL_HELD_SQL.contains("scan_outbox"));
        assert!(CLAIM_STILL_HELD_SQL.contains("'processing'"));
    }

    #[test]
    fn long_error_messages_truncate_to_2000_chars() {
        // Mirrors the slice in record_scan_failure / mark_failed parity note.
        let message: String = "x".repeat(5000).chars().take(2000).collect();
        assert_eq!(message.chars().count(), 2000);
    }
}
