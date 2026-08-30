//! Outbox claim/process loop + maintenance sweeps — port of
//! `apps/scan-worker/src/worker-loop.ts`.
//!
//! Why a hand-rolled Postgres outbox here instead of the durable queue (which
//! the mail-worker uses)? Scanning is a *durable gate on the publish path*:
//! the registry upsert writes a `scan_outbox` row in the SAME transaction as
//! the artifact, so a published artifact can never be missing its scan intent.
//! This worker claims rows with FOR UPDATE SKIP LOCKED and owns its own
//! retry/backoff, stuck-scan reclaim, and idempotent rescans against that
//! table.

use chrono::{DateTime, Duration, Utc};
use db::Db;
use futures::StreamExt;

use crate::pipeline::PipelineContext;
use crate::scan_outbox_rows::{CLAIMED_ATTEMPT_FILTER_SQL, ClaimedScanIntent, telemetry_carrier};
use crate::worker_loop_sql as sql;

/// Default per-artifact scan deadline as a fraction of the reclaim timeout
/// (`DEFAULT_SCAN_DEADLINE_FRACTION`): the deadline must fire BEFORE
/// [`reclaim_stuck_scans`] would steal the row so the timed-out attempt fails
/// itself cleanly (retry backoff) instead of being flipped underneath while
/// still running.
const DEFAULT_SCAN_DEADLINE_FRACTION: f64 = 0.9;

/// Optional plugin hook extracting referenced digests from package metadata
/// (`referencedDigests`).
type ReferencedDigestsHook =
    std::sync::Arc<dyn Fn(&serde_json::Value) -> Vec<String> + Send + Sync>;

/// Backoff schedule for failed attempts (`markFailed`):
/// `min(60_000ms, 1_000ms * 2**attempts)` — capped exponential.
#[must_use]
pub fn mark_failed_backoff_ms(attempts: i32) -> u64 {
    let exponent = u32::try_from(attempts.max(0)).unwrap_or(u32::MAX).min(24);
    1_000_u64.saturating_mul(1_u64 << exponent).min(60_000)
}

/// Lock-heartbeat cadence (`runScanCycle`): refresh at most every tenth of the
/// reclaim timeout, never under 10s or over 30s.
#[must_use]
pub fn heartbeat_interval_ms(scan_reclaim_timeout_seconds: u64) -> u64 {
    (scan_reclaim_timeout_seconds * 1000 / 10).clamp(10_000, 30_000)
}

/// Default hard wall-clock budget for one artifact scan (`runScanCycle`):
/// just under the reclaim timeout so a timed-out attempt fails itself before
/// [`reclaim_stuck_scans`] flips the row underneath it.
#[must_use]
pub fn default_scan_deadline_ms(scan_reclaim_timeout_seconds: u64) -> u64 {
    (f64::from(u32::try_from(scan_reclaim_timeout_seconds).unwrap_or(u32::MAX))
        * 1000.0
        * DEFAULT_SCAN_DEADLINE_FRACTION) as u64
}

/// Tunables for the claim/process loop and its maintenance sweeps
/// (`ScanWorkerConfig`), derived from the validated environment.
#[derive(Clone, Copy, Debug)]
pub struct ScanWorkerConfig {
    pub batch_size: usize,
    pub concurrency: usize,
    pub polling_interval_seconds: f64,
    pub max_attempts: i32,
    pub upload_reaper_batch_size: i64,
    pub upload_reaper_interval_seconds: u64,
    pub blob_gc_batch_size: i64,
    pub blob_gc_grace_seconds: i64,
    pub blob_gc_interval_seconds: u64,
    pub scan_reclaim_interval_seconds: u64,
    pub scan_reclaim_timeout_seconds: u64,
    /// Hard wall-clock budget for one artifact scan; `None` derives from the
    /// reclaim timeout ([`default_scan_deadline_ms`]).
    pub scan_deadline_ms: Option<u64>,
    pub retention_apply_batch_size: i64,
    pub retention_apply_interval_seconds: u64,
}

impl ScanWorkerConfig {
    /// Derive the config from validated env values (`runScanWorker` wiring).
    #[must_use]
    pub fn from_env(env: &config::Env) -> Self {
        let w = &env.workers;
        let batch_size = w.scan_worker_batch_size.max(1) as usize;
        Self {
            batch_size,
            concurrency: batch_size.min(w.scan_worker_concurrency.max(1) as usize),
            polling_interval_seconds: w.scan_worker_poll_interval_seconds,
            max_attempts: i32::try_from(w.scan_worker_max_attempts).unwrap_or(i32::MAX),
            upload_reaper_batch_size: w.upload_reaper_batch_size.max(1) as i64,
            upload_reaper_interval_seconds: w.upload_reaper_interval_seconds,
            blob_gc_batch_size: w.blob_gc_batch_size.max(1) as i64,
            blob_gc_grace_seconds: w.blob_gc_grace_seconds as i64,
            blob_gc_interval_seconds: w.blob_gc_interval_seconds,
            scan_reclaim_interval_seconds: w.scan_reclaim_interval_seconds,
            scan_reclaim_timeout_seconds: w.scan_reclaim_timeout_seconds,
            scan_deadline_ms: None,
            retention_apply_batch_size: w.retention_apply_batch_size.max(1) as i64,
            retention_apply_interval_seconds: w.retention_apply_interval_seconds,
        }
    }
}

/// Outcome counters of one scheduled retention sweep (`RetentionSweepResult`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetentionSweepResult {
    pub policies: usize,
    pub applied: usize,
    pub pruned: i64,
    pub skipped: usize,
    pub failed: usize,
}

/// Blob-GC sweep counters (`BlobGcSweepResult`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobGcSweepResult {
    pub candidates: usize,
    pub reclaimed: usize,
}

type PgQuery<'a> = sqlx::query::Query<'a, sqlx::Postgres, sqlx::postgres::PgArguments>;

/// Compose a statement whose SQL text is built from audited constants
/// (`AssertSqlSafe`): every fragment is a crate-owned const or literal, never
/// user input; values ride through bind parameters.
fn sql_query(sql: String) -> PgQuery<'static> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
}

// ---------------------------------------------------------------------------
// Claim / finalize
// ---------------------------------------------------------------------------

/// Claim up to `limit` pending scan_outbox rows in one atomic UPDATE…FOR UPDATE
/// SKIP LOCKED, stamping each with an incremented attempts count that doubles
/// as the optimistic-concurrency token for the terminal write
/// (`claimScanIntents`).
///
/// The retry budget is per publish generation, not lifetime: a pending row
/// whose last_error is NULL has never failed an attempt — fresh inserts and
/// re-publishes both clear last_error — so such a row restarts its counter at
/// 1 instead of inheriting the exhausted budget of the generation it
/// superseded.
///
/// # Errors
/// Propagates the claim-query failure.
pub async fn claim_scan_intents(
    database: &Db,
    limit: usize,
) -> Result<Vec<ClaimedScanIntent>, crate::WorkerError> {
    let rows: Vec<(uuid::Uuid, uuid::Uuid, i32, Option<serde_json::Value>)> =
        sqlx::query_as(sql::CLAIM_SQL)
            .bind(sql::PENDING)
            .bind(i64::try_from(limit.max(1)).unwrap_or(i64::MAX))
            .fetch_all(database.pool())
            .await
            .map_err(|e| crate::WorkerError(format!("claim failed: {e}")))?;
    Ok(rows
        .into_iter()
        .map(|(id, artifact_id, attempts, telemetry)| ClaimedScanIntent {
            id,
            artifact_id,
            attempts,
            telemetry: telemetry_carrier(telemetry.as_ref()),
        })
        .collect())
}

/// Periodic lock heartbeat refreshing `locked_at` so [`reclaim_stuck_scans`]
/// does not reclaim a live, long-running scan (`startLockHeartbeat`). Uses the
/// claimed-attempt filter: if a reclaim or another worker picks up the row,
/// the filter no longer matches and the heartbeat UPDATE becomes a no-op.
/// Failures are benign and retried next tick.
struct HeartbeatGuard(tokio::task::JoinHandle<()>);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn start_lock_heartbeat(
    database: &Db,
    intent: &ClaimedScanIntent,
    interval: std::time::Duration,
) -> HeartbeatGuard {
    let pool = database.pool().clone();
    let id = intent.id;
    let attempts = intent.attempts;
    let handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let _ = sql_query(format!(
                "UPDATE scan_outbox SET locked_at = now(), updated_at = now() \
                 WHERE {CLAIMED_ATTEMPT_FILTER_SQL}"
            ))
            .bind(id)
            .bind(sql::PROCESSING)
            .bind(attempts)
            .execute(&pool)
            .await;
        }
    });
    HeartbeatGuard(handle)
}

/// Acknowledge success under the optimistic-concurrency filter plus the
/// republish guard (`markSucceeded`).
///
/// A re-publish landing between the verdict write and this acknowledgement
/// resets the artifact to 'pending' while deliberately leaving this
/// 'processing' row untouched. Marking the row succeeded in that window would
/// strand the pending artifact with no pending scan intent, so the guarded
/// UPDATE refuses — and the row is requeued `pending` below for an immediate
/// rescan of the new generation instead. Clearing last_error on the requeue
/// marks it as a fresh generation for the claim-time budget reset.
async fn mark_succeeded(
    database: &Db,
    intent: &ClaimedScanIntent,
) -> Result<(), crate::WorkerError> {
    let finalized = sqlx::query_scalar::<_, uuid::Uuid>(sqlx::AssertSqlSafe(format!(
        "UPDATE scan_outbox SET status = 'succeeded', locked_at = NULL, last_error = NULL, updated_at = now() \
         WHERE {CLAIMED_ATTEMPT_FILTER_SQL} \
           AND NOT EXISTS ( \
             SELECT 1 FROM artifacts republished \
             WHERE republished.id = $4 AND republished.state = 'pending'::artifact_state) \
         RETURNING id"
    )))
    .bind(intent.id)
    .bind(sql::PROCESSING)
    .bind(intent.attempts)
    .bind(intent.artifact_id)
    .fetch_optional(database.pool())
    .await
    .map_err(|e| crate::WorkerError(format!("mark succeeded failed: {e}")))?;

    if finalized.is_none() {
        sql_query(format!(
            "UPDATE scan_outbox SET status = 'pending', locked_at = NULL, last_error = NULL, \
                 next_attempt_at = now(), updated_at = now() WHERE {CLAIMED_ATTEMPT_FILTER_SQL}"
        ))
        .bind(intent.id)
        .bind(sql::PROCESSING)
        .bind(intent.attempts)
        .execute(database.pool())
        .await
        .map_err(|e| crate::WorkerError(format!("mark requeue failed: {e}")))?;
    }
    Ok(())
}

/// Finalize a failed attempt (`markFailed`): requeue `pending` below the
/// attempts cap with capped-exponential backoff, terminal `failed` at the cap.
/// An empty error message becomes the generic marker because a NULL last_error
/// on a pending row means "fresh publish generation" for the claim-time budget
/// reset. Messages truncate to 2000 chars.
async fn mark_failed(
    database: &Db,
    intent: &ClaimedScanIntent,
    err_message: &str,
    max_attempts: i32,
) -> Result<(), crate::WorkerError> {
    let retry = intent.attempts < max_attempts;
    let last_error = if err_message.is_empty() { "scan attempt failed" } else { err_message };
    let last_error: String = last_error.chars().take(2000).collect();
    let next_attempt_at: DateTime<Utc> =
        Utc::now() + Duration::milliseconds(mark_failed_backoff_ms(intent.attempts) as i64);
    sql_query(format!(
        "UPDATE scan_outbox SET status = $4, locked_at = NULL, last_error = $5, \
             next_attempt_at = $6, updated_at = now() WHERE {CLAIMED_ATTEMPT_FILTER_SQL}"
    ))
    .bind(intent.id)
    .bind(sql::PROCESSING)
    .bind(intent.attempts)
    .bind(if retry { "pending" } else { "failed" })
    .bind(last_error)
    .bind(next_attempt_at)
    .execute(database.pool())
    .await
    .map_err(|e| crate::WorkerError(format!("mark failed write: {e}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Maintenance sweeps
// ---------------------------------------------------------------------------

/// Reap expired upload sessions by delegating to the platform's exposed sweep
/// (`reapExpiredUploads` → `registry-platform::reap_expired_content_upload_sessions`).
/// Whole-sweep failures are absorbed so the scheduler never aborts the loop.
pub async fn reap_expired_uploads(ctx: &PipelineContext, batch_size: i64) {
    let _guard = tracing::info_span!(
        "upload_sessions.reap_expired",
        "upload_reaper.batch_size" = batch_size
    )
    .entered();
    match registry_platform::reap_expired_content_upload_sessions(
        &ctx.db,
        ctx.blob_store.as_ref(),
        batch_size,
        Utc::now(),
    )
    .await
    {
        Ok((aborted, cleaned)) if aborted > 0 || cleaned > 0 => {
            tracing::info!(aborted, cleaned, "expired upload sessions reaped");
        }
        Ok(_) => {}
        Err(err) => tracing::error!(error = %err, "expired upload session reaper failed"),
    }
}

/// Best-effort CAS GC past the grace period (`sweepBlobs`). The candidate
/// selection CTE is ported verbatim from TS `sweepUnreferencedCasBlobs`; each
/// candidate reclaims through the platform's digest-locked, grace-aware
/// helper. Whole-sweep failures are absorbed.
pub async fn sweep_blobs(ctx: &PipelineContext, batch_size: i64, grace_seconds: i64) {
    let _guard = tracing::info_span!(
        "blob_gc.sweep",
        "blob_gc.batch_size" = batch_size,
        "blob_gc.grace_seconds" = grace_seconds,
    )
    .entered();
    let cutoff = Utc::now() - Duration::seconds(grace_seconds);
    let run = async {
        let digests: Vec<(String,)> = sqlx::query_as(sql::BLOB_GC_CANDIDATES_SQL)
            .bind(cutoff)
            .bind(batch_size)
            .fetch_all(ctx.db.pool())
            .await
            .map_err(|e| crate::WorkerError(format!("blob gc candidates failed: {e}")))?;
        let candidates = digests.len();
        let mut reclaimed = 0_usize;
        for (digest,) in &digests {
            // delete_unreferenced_cas_blob is best-effort internally; verify
            // the CAS object actually went away to count real reclaims.
            let before = ctx.blob_store.exists(digest).await.unwrap_or(true);
            registry_platform::delete_unreferenced_cas_blob(
                &ctx.db,
                ctx.blob_store.as_ref(),
                digest,
                grace_seconds,
            )
            .await;
            let after = ctx.blob_store.exists(digest).await.unwrap_or(true);
            if before && !after {
                reclaimed += 1;
            }
        }
        Ok::<(usize, usize), crate::WorkerError>((candidates, reclaimed))
    };
    match run.await {
        Ok((candidates, reclaimed)) if candidates > 0 || reclaimed > 0 => {
            tracing::info!(candidates, reclaimed, "unreferenced CAS blobs swept");
        }
        Ok(_) => {}
        Err(err) => tracing::error!(error = %err, "unreferenced CAS blob sweeper failed"),
    }
}

/// Reclaim stuck scans: rows left `processing` past the reclaim timeout flip
/// back to `pending`, or exhaust to `failed` once their attempts reach the cap
/// (`reclaimStuckScans`). Attempts were already incremented at claim time, so
/// this mirrors `mark_failed`. Failures are absorbed.
///
/// Returns the number of reclaimed rows (test/diagnostic convenience).
pub async fn reclaim_stuck_scans(
    ctx: &PipelineContext,
    timeout_seconds: u64,
    max_attempts: i32,
) -> usize {
    let _guard = tracing::info_span!(
        "scan.outbox.reclaim_stuck",
        "scan.reclaim.timeout_seconds" = timeout_seconds,
    )
    .entered();
    let result = sqlx::query_scalar::<_, uuid::Uuid>(sql::RECLAIM_STUCK_SQL)
        .bind(f64::from(u32::try_from(timeout_seconds).unwrap_or(u32::MAX)))
        .bind(max_attempts)
        .fetch_all(ctx.db.pool())
        .await;
    match result {
        Ok(rows) if !rows.is_empty() => {
            tracing::warn!(
                reclaimed = rows.len(),
                timeout_seconds,
                "reclaimed stuck scan_outbox rows"
            );
            rows.len()
        }
        Ok(_) => 0,
        Err(err) => {
            tracing::error!(error = %err, "stuck scan reclaim failed");
            0
        }
    }
}

/// Extract the rule the retention engine can execute from a policy row
/// (`supportedKeepLastN`): the engine prunes the newest-N window with a
/// soft-delete (`action: "delete"`); other actions / non-positive keepLastN
/// rules are not implemented and must not be silently misapplied.
fn supported_keep_last_n(action: &str, rules: &serde_json::Value) -> Option<i64> {
    if action != "delete" {
        return None;
    }
    let keep_last_n = rules.get("keepLastN").and_then(serde_json::Value::as_i64);
    keep_last_n.filter(|n| *n >= 1)
}

async fn referenced_digests_hook(
    ctx: &PipelineContext,
    repository_id: uuid::Uuid,
) -> Option<ReferencedDigestsHook> {
    let module_id: Option<(String,)> =
        sqlx::query_as("SELECT module_id FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(ctx.db.pool())
            .await
            .ok()?;
    ctx.plugins.lookup(&module_id?.0)?.scan_provider()?.referenced_digests
}

enum RetentionPolicyOutcome {
    Applied(i64),
    Skipped,
    Failed,
}

fn retention_execution_outcome<E: std::fmt::Display>(
    policy_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    keep_last_n: i64,
    result: Result<i64, E>,
) -> RetentionPolicyOutcome {
    match result {
        Ok(pruned) => {
            if pruned > 0 {
                tracing::info!(
                    policy_id = %policy_id,
                    repository_id = %repository_id,
                    keep_last_n,
                    pruned,
                    "scheduled retention pruned versions"
                );
            }
            RetentionPolicyOutcome::Applied(pruned)
        }
        Err(err) => {
            tracing::error!(
                policy_id = %policy_id,
                repository_id = %repository_id,
                error = %err,
                "scheduled retention failed for repository"
            );
            RetentionPolicyOutcome::Failed
        }
    }
}

async fn apply_retention_policy(
    ctx: &PipelineContext,
    policy_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    action: &str,
    rules: &serde_json::Value,
) -> RetentionPolicyOutcome {
    let Some(keep_last_n) = supported_keep_last_n(action, rules) else {
        tracing::warn!(
            policy_id = %policy_id,
            repository_id = %repository_id,
            action,
            rules = %rules,
            "retention policy skipped: no rule the engine supports"
        );
        return RetentionPolicyOutcome::Skipped;
    };
    let extract = referenced_digests_hook(ctx, repository_id).await;
    let digests = |metadata: &serde_json::Value| -> Vec<String> {
        extract.as_ref().map_or_else(Vec::new, |hook| hook(metadata))
    };
    let result = registry_platform::apply_retention(
        &ctx.db,
        ctx.blob_store.as_ref(),
        repository_id,
        keep_last_n,
        &digests,
        ctx.env.workers.blob_gc_grace_seconds as i64,
    )
    .await;
    retention_execution_outcome(policy_id, repository_id, keep_last_n, result)
}

fn record_retention_outcome(result: &mut RetentionSweepResult, outcome: RetentionPolicyOutcome) {
    match outcome {
        RetentionPolicyOutcome::Applied(pruned) => {
            result.applied += 1;
            result.pruned += pruned;
        }
        RetentionPolicyOutcome::Skipped => result.skipped += 1,
        RetentionPolicyOutcome::Failed => result.failed += 1,
    }
}

fn log_retention_summary(result: RetentionSweepResult) {
    if result.policies == 0 {
        return;
    }
    tracing::info!(
        policies = result.policies,
        applied = result.applied,
        skipped = result.skipped,
        failed = result.failed,
        pruned = result.pruned,
        "scheduled retention sweep completed"
    );
}

/// Apply persisted per-repository retention policies through the platform's
/// retention engine with the module plugin's `referencedDigests` hook
/// (`applyDueRetentionPolicies`, scheduled retention #323). Org-wide rows have
/// no engine semantics yet and are excluded. Failures are isolated per
/// repository; only a failing policy query aborts the sweep.
pub async fn apply_retention_policies(
    ctx: &PipelineContext,
    batch_size: i64,
) -> RetentionSweepResult {
    let _guard =
        tracing::info_span!("retention.apply", "retention.batch_size" = batch_size).entered();
    let mut result = RetentionSweepResult::default();
    let rows: Vec<(uuid::Uuid, uuid::Uuid, String, serde_json::Value)> =
        match sqlx::query_as(sql::RETENTION_POLICIES_SQL)
            .bind(batch_size)
            .fetch_all(ctx.db.pool())
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(error = %err, "scheduled retention sweep failed");
                return result;
            }
        };
    result.policies = rows.len();
    for (policy_id, repository_id, action, rules) in rows {
        let outcome = apply_retention_policy(ctx, policy_id, repository_id, &action, &rules).await;
        record_retention_outcome(&mut result, outcome);
    }
    log_retention_summary(result);
    result
}

// ---------------------------------------------------------------------------
// Per-intent processing + cycle
// ---------------------------------------------------------------------------

async fn scan_with_deadline(
    ctx: &PipelineContext,
    intent: &ClaimedScanIntent,
    scanner_runtime: &scanner::ScannerRuntime,
    deadline_ms: Option<u64>,
) -> Result<(), crate::WorkerError> {
    let scanning = crate::pipeline::process_scan(ctx, intent.artifact_id, scanner_runtime);
    let Some(ms) = deadline_ms.filter(|ms| *ms > 0) else {
        return scanning.await;
    };
    let message = format!("scan deadline of {ms}ms exceeded for artifact {}", intent.artifact_id);
    tokio::time::timeout(std::time::Duration::from_millis(ms), scanning)
        .await
        .unwrap_or(Err(crate::WorkerError(message)))
}

async fn record_failed_intent(
    ctx: &PipelineContext,
    intent: &ClaimedScanIntent,
    scan_error: &crate::WorkerError,
    max_attempts: i32,
) {
    tracing::error!(
        artifact_id = %intent.artifact_id,
        attempt = intent.attempts,
        error = %scan_error,
        "scan job failed"
    );
    record_scan_failure(ctx, intent, scan_error).await;
    finalize_failed_intent(ctx, intent, scan_error, max_attempts).await;
}

async fn record_scan_failure(
    ctx: &PipelineContext,
    intent: &ClaimedScanIntent,
    scan_error: &crate::WorkerError,
) {
    if let Err(record_err) = crate::scan_results::record_scan_failure(
        &ctx.db,
        intent.artifact_id,
        &scan_error.to_string(),
    )
    .await
    {
        tracing::error!(
            artifact_id = %intent.artifact_id,
            original_error = %scan_error,
            error = %record_err,
            "scan failure recording failed"
        );
    }
}

async fn finalize_failed_intent(
    ctx: &PipelineContext,
    intent: &ClaimedScanIntent,
    scan_error: &crate::WorkerError,
    max_attempts: i32,
) {
    if let Err(db_err) = mark_failed(&ctx.db, intent, &scan_error.to_string(), max_attempts).await {
        tracing::error!(
            outbox_id = %intent.id,
            artifact_id = %intent.artifact_id,
            error = %db_err,
            "failed to finalize scan intent"
        );
    }
}

async fn record_successful_intent(ctx: &PipelineContext, intent: &ClaimedScanIntent) {
    if let Err(db_err) = mark_succeeded(&ctx.db, intent).await {
        tracing::error!(
            outbox_id = %intent.id,
            artifact_id = %intent.artifact_id,
            error = %db_err,
            "failed to finalize scan intent"
        );
    }
}

/// Process one claimed intent: run the scan pipeline then finalize the row
/// (`processClaimedIntent`).
///
/// The per-artifact span runs inside the telemetry context stamped on the row
/// at publish time (issue #341), so `scan.outbox.process` parents to the
/// publish trace exactly the way `instrumentQueueJob` links queue jobs to
/// their enqueue.
pub async fn process_claimed_intent(
    ctx: &PipelineContext,
    intent: &ClaimedScanIntent,
    scanner_runtime: &scanner::ScannerRuntime,
    config_max_attempts: i32,
    heartbeat_ms: Option<u64>,
    deadline_ms: Option<u64>,
) {
    let _heartbeat = heartbeat_ms
        .filter(|ms| *ms > 0)
        .map(|ms| start_lock_heartbeat(&ctx.db, intent, std::time::Duration::from_millis(ms)));

    let outcome = observability::with_telemetry_context(intent.telemetry.clone(), async {
        let _guard = tracing::info_span!(
            "scan.outbox.process",
            "scan.outbox.id" = %intent.id,
            "artifact.id" = %intent.artifact_id,
            "scan.outbox.attempts" = intent.attempts,
        )
        .entered();
        scan_with_deadline(ctx, intent, scanner_runtime, deadline_ms).await
    })
    .await;

    match outcome {
        Ok(()) => record_successful_intent(ctx, intent).await,
        Err(scan_error) => {
            record_failed_intent(ctx, intent, &scan_error, config_max_attempts).await;
        }
    }
}

/// Run one claim/process cycle: claim a batch and fan it out under the
/// concurrency budget (`runScanCycle`). Returns the claimed count; an empty
/// batch (or a failed claim) sleeps one poll interval first.
pub async fn run_scan_cycle(
    ctx: &PipelineContext,
    config: &ScanWorkerConfig,
    scanner_runtime: &scanner::ScannerRuntime,
) -> usize {
    let result = async {
        let _guard =
            tracing::info_span!("scan.outbox.claim", "worker.batch_size" = config.batch_size)
                .entered();
        let intents = claim_scan_intents(&ctx.db, config.batch_size).await?;
        if intents.is_empty() {
            tokio::time::sleep(poll_interval(config)).await;
            return Ok::<usize, crate::WorkerError>(0);
        }
        let heartbeat_ms = heartbeat_interval_ms(config.scan_reclaim_timeout_seconds);
        let deadline_ms = config
            .scan_deadline_ms
            .unwrap_or_else(|| default_scan_deadline_ms(config.scan_reclaim_timeout_seconds));
        futures::stream::iter(intents.iter().map(|intent| {
            process_claimed_intent(
                ctx,
                intent,
                scanner_runtime,
                config.max_attempts,
                Some(heartbeat_ms),
                Some(deadline_ms),
            )
        }))
        .buffer_unordered(config.concurrency.max(1))
        .collect::<Vec<_>>()
        .await;
        Ok(intents.len())
    };
    match result.await {
        Ok(count) => count,
        Err(err) => {
            tracing::error!(error = %err, "scan cycle failed");
            tokio::time::sleep(poll_interval(config)).await;
            0
        }
    }
}

fn poll_interval(config: &ScanWorkerConfig) -> std::time::Duration {
    let millis = (config.polling_interval_seconds * 1000.0).max(0.0);
    std::time::Duration::from_millis(millis as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Parity: worker-loop.test.ts markFailed backoff — TS computes
    // min(60_000, 1_000 * 2**attempts) at finalize time; the schedule is
    // pinned here as a pure function.
    #[test]
    fn backoff_doubles_and_caps_at_60_seconds() {
        assert_eq!(mark_failed_backoff_ms(0), 1_000);
        assert_eq!(mark_failed_backoff_ms(1), 2_000);
        assert_eq!(mark_failed_backoff_ms(2), 4_000);
        assert_eq!(mark_failed_backoff_ms(3), 8_000);
        assert_eq!(mark_failed_backoff_ms(4), 16_000);
        assert_eq!(mark_failed_backoff_ms(5), 32_000);
        assert_eq!(mark_failed_backoff_ms(6), 60_000, "capped");
        assert_eq!(mark_failed_backoff_ms(20), 60_000);
        assert_eq!(mark_failed_backoff_ms(-3), 1_000, "negative attempts clamp to first retry");
    }

    #[test]
    fn heartbeat_interval_clamps_between_ten_and_thirty_seconds() {
        assert_eq!(
            heartbeat_interval_ms(900),
            30_000,
            "900s/10 = 90s clamps down to the 30s ceiling"
        );
        assert_eq!(heartbeat_interval_ms(300), 30_000, "300s/10 = 30s exactly");
        assert_eq!(heartbeat_interval_ms(100), 10_000, "100s/10 = 10s floor");
        assert_eq!(heartbeat_interval_ms(50), 10_000, "50s/10 = 5s → clamped up to 10s");
        assert_eq!(heartbeat_interval_ms(0), 10_000, "degenerate timeout still floors at 10s");
    }

    #[test]
    fn default_deadline_is_ninety_percent_of_the_reclaim_timeout() {
        assert_eq!(default_scan_deadline_ms(900), 810_000);
        assert_eq!(default_scan_deadline_ms(60), 54_000);
    }

    // Parity: worker-loop.test.ts ScanWorkerConfig derivation from env.
    #[test]
    fn config_from_env_derives_batch_concurrency_and_intervals() {
        let env = config::Env::load_from([("SCANNER_ENABLED", "true")]).unwrap();
        let config = ScanWorkerConfig::from_env(&env);
        assert_eq!(config.batch_size, 16);
        assert_eq!(config.concurrency, 4);
        assert_eq!(config.max_attempts, 5);
        assert_eq!(config.scan_reclaim_timeout_seconds, 900);
        assert_eq!(
            config.scan_deadline_ms, None,
            "deadline derives from the reclaim timeout unless set explicitly"
        );
    }

    // Parity: retention-sweep keepLastN gate (`supportedKeepLastN`).
    #[test]
    fn only_delete_actions_with_positive_integer_keep_last_n_are_supported() {
        let rules = serde_json::json!({ "keepLastN": 5 });
        assert_eq!(supported_keep_last_n("delete", &rules), Some(5));
        assert_eq!(supported_keep_last_n("keep", &rules), None, "other actions are skipped");
        assert_eq!(supported_keep_last_n("delete", &serde_json::json!({})), None);
        assert_eq!(supported_keep_last_n("delete", &serde_json::json!({ "keepLastN": 0 })), None);
        assert_eq!(supported_keep_last_n("delete", &serde_json::json!({ "keepLastN": -1 })), None);
    }
}
