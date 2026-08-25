//! Postgres-backed durable job queue (pg-boss replacement, contract §4.6).
//!
//! Semantics ported from `packages/queue` + pg-boss defaults the TS code
//! relies on:
//! - claim loop with `FOR UPDATE SKIP LOCKED` batch fetch,
//! - visibility via `started_at` + 15-minute lock timeout (claim takeover),
//! - attempts / `max_attempts` (default 5) with exponential backoff
//!   (base 3s, cap 60s),
//! - complete/fail recording an `output` jsonb payload,
//! - graceful stop via a watch channel (in-flight jobs finish, no new claims),
//! - maintenance sweep: completed rows retained 24h, abandoned actives reaped.

use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use futures::future::join_all;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;
use uuid::Uuid;

use crate::backoff::{LOCK_TIMEOUT_SECS, retention_cutoff};
use crate::error::{QueueError, Result};
use crate::model::Job;
use db::Db;

/// Poll interval between empty claim rounds (mail-worker parity: 0.5s).
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// How often the maintenance sweep runs inside the worker loop.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Queue {
    pool: PgPool,
    stop: Arc<watch::Sender<bool>>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue").finish_non_exhaustive()
    }
}

impl Queue {
    /// Create a queue handle and lazily apply the embedded schema.
    pub async fn new(db: Db) -> Result<Self> {
        let pool = db.pool().clone();
        sqlx::raw_sql(crate::migration::MIGRATION_SQL).execute(&pool).await?;
        let (stop, _) = watch::channel(false);
        Ok(Self { pool, stop: Arc::new(stop) })
    }

    /// Enqueue a job; `delay` defers its first delivery (`run_at = now()+delay`).
    pub async fn enqueue(
        &self,
        name: &str,
        payload: &Value,
        delay: Option<Duration>,
    ) -> Result<Uuid> {
        let run_at = match delay {
            None => None,
            Some(d) => Some(
                Utc::now()
                    + ChronoDuration::from_std(d)
                        .map_err(|e| QueueError::InvalidDelay(e.to_string()))?,
            ),
        };
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO queue_jobs (name, payload, run_at)
             VALUES ($1, $2, COALESCE($3, now()))
             RETURNING id",
        )
        .bind(name)
        .bind(payload)
        .bind(run_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    /// Mark a job completed, recording its output. Returns false when the job
    /// was no longer active (e.g. reclaimed after the lock timeout) — callers
    /// treat that like an ack failure so the work is retried idempotently.
    pub async fn complete(&self, id: Uuid, output: Option<&Value>) -> Result<bool> {
        let res = sqlx::query(crate::migration::COMPLETE_SQL)
            .bind(id)
            .bind(output)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Mark a job failed. Retries with exponential backoff while attempts
    /// remain under `max_attempts`, otherwise transitions to terminal `failed`.
    /// The recorded output captures the failure reason. Returns false when the
    /// job was no longer active (e.g. reclaimed after the lock timeout).
    pub async fn fail(&self, id: Uuid, error: &str) -> Result<bool> {
        let output = json!({ "error": error });
        let state: Option<String> = sqlx::query_scalar(crate::migration::FAIL_SQL)
            .bind(id)
            .bind(&output)
            .fetch_optional(&self.pool)
            .await?;
        match state {
            Some(state) => {
                tracing::debug!(job = %id, final_state = %state, "queue job failed");
                Ok(true)
            }
            None => {
                tracing::debug!(job = %id, "queue fail ack raced reclaim; ignoring");
                Ok(false)
            }
        }
    }

    /// Claim up to `batch` due jobs for `name`.
    ///
    /// Due = `created` rows past `run_at`, plus `active` rows whose claimant is
    /// presumed dead (`started_at` older than the lock timeout). SKIP LOCKED
    /// keeps concurrent workers from double-claiming.
    pub async fn claim(&self, name: &str, batch: i64) -> Result<Vec<Job>> {
        let rows: Vec<(Uuid, String, Value)> = sqlx::query_as(crate::migration::CLAIM_SQL)
            .bind(name)
            .bind(LOCK_TIMEOUT_SECS)
            .bind(batch)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(|(id, name, payload)| Job { id, name, payload }).collect())
    }

    /// Graceful stop: no new claims are made after this returns; already
    /// claimed jobs finish their current execution. Idempotent.
    pub async fn stop(&self) {
        let _ = self.stop.send(true);
    }

    /// Worker claim loop for one queue name.
    ///
    /// Claims waves of at most `concurrency` jobs and processes each wave
    /// concurrently (mail-worker parity: batchSize 8). Per-job failure
    /// isolation mirrors the TS runtime: every handler result is acked or
    /// failed individually, so one bad job never re-delivers its siblings.
    /// Handler results must be idempotent — reclaim after the lock timeout
    /// can redeliver a job whose claimant died mid-execution.
    pub async fn run_worker<F, Fut, E>(&self, name: &str, concurrency: usize, h: F) -> Result<()>
    where
        F: Fn(Job) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::result::Result<(), E>> + Send + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let mut stop_rx = self.stop.subscribe();
        let handler = Arc::new(h);
        tracing::info!(
            queue = %name,
            concurrency,
            poll_interval_ms = POLL_INTERVAL.as_millis(),
            "queue worker starting"
        );

        // Run the sweep once immediately, then on the maintenance cadence.
        let mut last_maintenance = tokio::time::Instant::now() - MAINTENANCE_INTERVAL;

        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }

            if last_maintenance.elapsed() >= MAINTENANCE_INTERVAL {
                self.maintenance().await?;
                last_maintenance = tokio::time::Instant::now();
            }

            let wave = self.claim(name, concurrency as i64).await?;
            if wave.is_empty() {
                tokio::select! {
                    _ = tokio::time::sleep(POLL_INTERVAL) => {}
                    _ = stop_rx.changed() => {}
                }
                continue;
            }

            let mut handles = Vec::with_capacity(wave.len());
            for job in wave {
                let handler = Arc::clone(&handler);
                let this = self.clone();
                handles.push(tokio::spawn(async move {
                    // Handler errors are boxed immediately: E carries no Send
                    // bound, and a match-scrutinee temporary would otherwise
                    // keep the unboxed E alive across the awaits below, making
                    // this spawned future non-Send.
                    let outcome: std::result::Result<
                        (),
                        Box<dyn std::error::Error + Send + Sync>,
                    > = handler(job.clone()).await.map_err(Into::into);
                    match outcome {
                        Ok(()) => {
                            if let Err(err) = this.complete(job.id, None).await {
                                // Ack failures count as job failures (TS parity):
                                // the job is retried and the handler must be idempotent.
                                tracing::warn!(job = %job.id, error = %err, "queue ack failed");
                                let _ = this.fail(job.id, &err.to_string()).await;
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                job = %job.id,
                                error = %err,
                                "queue job handler failed"
                            );
                            if let Err(fail_err) = this.fail(job.id, &err.to_string()).await {
                                tracing::error!(job = %job.id, error = %fail_err, "queue fail ack failed");
                            }
                        }
                    }
                }));
            }
            // A panicking handler leaves its job active; it is retried after
            // the lock timeout via reclaim. Never propagate into the loop.
            for res in join_all(handles).await {
                if let Err(join_err) = res {
                    tracing::error!(error = %join_err, "queue worker task panicked");
                }
            }
        }

        tracing::info!(queue = %name, "queue worker stopped gracefully");
        Ok(())
    }

    /// Maintenance sweep (contract §4.6): delete completed rows past the 24h
    /// retention window and reap abandoned actives back to retryable state.
    /// Also safe to call from external schedulers.
    pub async fn maintenance(&self) -> Result<()> {
        let cutoff = retention_cutoff(Utc::now());
        sqlx::query("DELETE FROM queue_jobs WHERE state = 'completed' AND updated_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        sqlx::query(crate::migration::REAP_SQL).bind(LOCK_TIMEOUT_SECS).execute(&self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backoff::{backoff_delay, is_reclaimable};
    use crate::model::JOB_STATE_ACTIVE;

    // Pure-logic guard: the SQL visibility predicate and its Rust mirror must
    // agree on the boundary (no DB required).
    #[test]
    fn lock_timeout_matches_reclaim_predicate() {
        let started = Utc::now();
        assert!(!is_reclaimable(
            JOB_STATE_ACTIVE,
            Some(started),
            started + ChronoDuration::seconds(LOCK_TIMEOUT_SECS as i64 - 1)
        ));
        assert!(is_reclaimable(
            JOB_STATE_ACTIVE,
            Some(started),
            started + ChronoDuration::seconds(LOCK_TIMEOUT_SECS as i64)
        ));
    }

    #[test]
    fn backoff_helper_agrees_with_contract_schedule() {
        assert_eq!(backoff_delay(1), Duration::from_secs(3));
        assert_eq!(backoff_delay(5), Duration::from_secs(48));
        assert_eq!(backoff_delay(9), Duration::from_secs(60));
    }
}
