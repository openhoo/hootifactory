//! mail-worker — durable `email.send` consumer (bin `hooti-mail-worker`).
//!
//! Port of `apps/mail-worker/src/worker.ts`; the idempotent send pipeline
//! ([`once`]) ports `send-email-once.ts`. Parity notes:
//!
//! - Queue knobs: `MAIL_WORKER_BATCH_SIZE` (default 8) drives the claim-wave
//!   concurrency; `MAIL_WORKER_POLL_INTERVAL_SECONDS` (default 0.5) matches
//!   the shared loop's poll cadence (`queue::POLL_INTERVAL`); the 15-minute
//!   lock timeout (`queue::LOCK_TIMEOUT_SECS`) equals the claim takeover
//!   threshold (`email::CLAIM_TAKEOVER_AFTER_SECS`).
//! - Handler: validate the payload at the dequeue boundary (a malformed
//!   payload fails its job with a readable [`MailJobError::InvalidJob`]
//!   instead of surfacing as a confusing SMTP/DB error), restore producer
//!   telemetry context from `payload.telemetry`, then run the idempotent send.
//! - Lifecycle: observability init with role `mail-worker`, optional
//!   `/worker/healthz` readiness server on `WORKER_PORT` (503 until the
//!   consumer is registered), and SIGTERM/SIGINT stopping the queue loop
//!   before the pooled SMTP transport closes.

mod once;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use observability::{TelemetryContextCarrier, instrument_queue_job};
use queue::{EMAIL_SEND, Job, Queue};
use serde_json::Value;

pub use once::{
    Clock, DeliveryLedger, EmailSender, MailJobError, PgDeliveryLedger, SystemClock,
    send_email_once,
};

/// Service role string (TS `serviceRole: "mail-worker"`).
pub const ROLE: &str = "mail-worker";
/// Human log label (TS `logLabel: "mail worker"`).
pub const LOG_LABEL: &str = "mail worker";

/// Worker tuning resolved from the `MAIL_WORKER_*` env knobs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MailWorkerConfig {
    /// Jobs claimed per wave (`MAIL_WORKER_BATCH_SIZE`, default 8).
    pub batch_size: usize,
    /// Seconds between empty poll rounds (`MAIL_WORKER_POLL_INTERVAL_SECONDS`,
    /// default 0.5). The shared queue loop currently polls at exactly this
    /// default (`queue::POLL_INTERVAL`); the knob stays threaded so the value
    /// is validated up front and logged at startup.
    pub poll_interval_seconds: f64,
}

impl MailWorkerConfig {
    /// Resolve from the validated environment.
    #[must_use]
    pub fn from_env(env: &config::Env) -> Self {
        Self::from_workers(&env.workers)
    }

    /// Resolve from the worker-tuning section (directly testable seam).
    #[must_use]
    pub fn from_workers(workers: &config::WorkersConfig) -> Self {
        Self {
            batch_size: usize::try_from(workers.mail_worker_batch_size.max(1))
                .unwrap_or(usize::MAX),
            poll_interval_seconds: workers.mail_worker_poll_interval_seconds,
        }
    }
}

/// Everything the queue handler needs; shared through an `Arc`.
///
/// The ledger and sender are concrete generics (the seams are trait-based for
/// testability); the binary instantiates
/// `MailWorker<PgDeliveryLedger, email::Mailer>`.
pub struct MailWorker<L: DeliveryLedger + 'static, S: EmailSender + 'static> {
    pub clock: Arc<dyn Clock>,
    pub ledger: Arc<L>,
    pub sender: Arc<S>,
}

impl<L: DeliveryLedger + 'static, S: EmailSender + 'static> MailWorker<L, S> {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, ledger: Arc<L>, sender: Arc<S>) -> Self {
        Self { clock, ledger, sender }
    }
}

impl<L: DeliveryLedger + 'static, S: EmailSender + 'static> std::fmt::Debug for MailWorker<L, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailWorker").finish_non_exhaustive()
    }
}

/// Extract the producer's telemetry context carrier from the raw job payload
/// (`payload.telemetry`; TS `WorkerJob.telemetry`). Malformed carriers degrade
/// to `None`: in TS an object with absent optional fields reads the same as no
/// carrier. Wire shape matches the db crate's carrier (the only serialized
/// carrier form in this rewrite, e.g. on `scan_outbox.telemetry`).
#[must_use]
fn telemetry_carrier_from_payload(payload: &Value) -> Option<TelemetryContextCarrier> {
    let raw = payload.get("telemetry")?;
    let carrier: db::TelemetryContextCarrier = serde_json::from_value(raw.clone()).ok()?;
    Some(TelemetryContextCarrier {
        trace: carrier.trace,
        request_id: carrier.request_id,
        correlation_id: carrier.correlation_id,
    })
}

/// Process one claimed `email.send` job: re-validate the untrusted payload at
/// the dequeue boundary, restore producer telemetry context, then run the
/// idempotent send under a CONSUMER span with `queue.*` metrics.
pub async fn handle_job<L, S>(worker: &MailWorker<L, S>, job: Job) -> Result<(), MailJobError>
where
    L: DeliveryLedger + 'static,
    S: EmailSender + 'static,
{
    // pg-boss job data is untrusted JSON from the database: re-validate it at
    // the dequeue boundary so a malformed payload fails its job with a
    // readable InvalidEmailJobError instead of surfacing as a confusing
    // SMTP/DB error.
    let parsed = email::parse_email_job(&job.payload)?;
    let carrier = telemetry_carrier_from_payload(&job.payload);
    // TS jobLogAttributes: { "messaging.message.id": String(job.id),
    //                         "email.template": data.template }.
    let attributes = vec![
        ("messaging.message.id", Value::from(job.id.to_string())),
        ("email.template", Value::from(parsed.template())),
    ];
    instrument_queue_job(
        EMAIL_SEND,
        carrier,
        attributes,
        send_email_once(
            worker.clock.as_ref(),
            worker.ledger.as_ref(),
            worker.sender.as_ref(),
            &parsed,
        ),
    )
    .await
}

/// Register the `email.send` consumer on `queue` and block until stopped.
///
/// Claims waves of at most `cfg.batch_size` jobs processed concurrently (TS
/// batchSize parity); per-job failures ack/fail individually so one bad job
/// never re-delivers its siblings. Returns once stopped; in-flight jobs finish
/// first ([`Queue::stop`] semantics).
pub async fn run<L, S>(
    queue: Queue,
    worker: Arc<MailWorker<L, S>>,
    cfg: MailWorkerConfig,
) -> queue::Result<()>
where
    L: DeliveryLedger + 'static,
    S: EmailSender + 'static,
{
    let concurrency = cfg.batch_size.max(1);
    tracing::info!(
        role = ROLE,
        queue = EMAIL_SEND,
        batch_size = concurrency,
        polling_interval_seconds = cfg.poll_interval_seconds,
        "{LOG_LABEL} starting"
    );
    queue
        .run_worker(EMAIL_SEND, concurrency, move |job| {
            let worker = Arc::clone(&worker);
            async move { handle_job(worker.as_ref(), job).await }
        })
        .await
}

/// Shared readiness flag behind `/worker/healthz`: 503 "starting" until the
/// queue consumer is registered, back to 503 while draining on shutdown.
#[derive(Debug, Clone, Default)]
pub struct Readiness(Arc<AtomicBool>);

impl Readiness {
    pub fn set(&self, ready: bool) {
        self.0.store(ready, Ordering::SeqCst);
    }

    #[must_use]
    pub fn get(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

async fn healthz(
    axum::extract::State(readiness): axum::extract::State<Readiness>,
) -> (axum::http::StatusCode, &'static str) {
    if readiness.get() {
        (axum::http::StatusCode::OK, "ok")
    } else {
        (axum::http::StatusCode::SERVICE_UNAVAILABLE, "starting")
    }
}

/// Router serving `GET /worker/healthz` (bound on 127.0.0.1, TS parity).
#[must_use]
pub fn health_router(readiness: Readiness) -> axum::Router {
    axum::Router::new().route("/worker/healthz", axum::routing::get(healthz)).with_state(readiness)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! Wiring-level pins: env knob mapping, telemetry-carrier extraction,
    //! retry classification through [`handle_job`], and lifecycle constants.

    use std::sync::Arc;

    use queue::Job;
    use uuid::Uuid;

    use super::{
        LOG_LABEL, MailJobError, MailWorker, MailWorkerConfig, ROLE, handle_job,
        telemetry_carrier_from_payload,
    };
    use crate::once::testing::{MockLedger, MockSender};

    fn workers_config(batch_size: u64, poll_interval_seconds: f64) -> config::WorkersConfig {
        config::WorkersConfig {
            worker_port: None,
            scan_worker_batch_size: 10,
            scan_worker_concurrency: 2,
            scan_worker_poll_interval_seconds: 1.0,
            scan_worker_max_attempts: 5,
            upload_reaper_interval_seconds: 60,
            upload_reaper_batch_size: 100,
            blob_gc_interval_seconds: 300,
            blob_gc_batch_size: 500,
            blob_gc_grace_seconds: 3600,
            scan_reclaim_interval_seconds: 60,
            scan_reclaim_timeout_seconds: 600,
            retention_apply_interval_seconds: 60,
            retention_apply_batch_size: 100,
            mail_worker_batch_size: batch_size,
            mail_worker_poll_interval_seconds: poll_interval_seconds,
        }
    }

    #[test]
    fn env_knobs_map_to_worker_config_with_ts_defaults() {
        // TS defaults: batchSize 8, pollingIntervalSeconds 0.5 (the config
        // crate mirrors them; here we pin the mapping itself).
        let cfg = MailWorkerConfig::from_workers(&workers_config(8, 0.5));
        assert_eq!(cfg.batch_size, 8);
        assert!((cfg.poll_interval_seconds - 0.5).abs() < f64::EPSILON);

        let custom = MailWorkerConfig::from_workers(&workers_config(3, 1.5));
        assert_eq!(custom.batch_size, 3);
        assert!((custom.poll_interval_seconds - 1.5).abs() < f64::EPSILON);
    }

    #[test]
    fn lock_timeout_parity_with_claim_takeover_threshold() {
        // A claim is only safe to steal after the original claimant's job
        // lock has expired: both thresholds must agree at 15 minutes.
        assert_eq!(
            queue::LOCK_TIMEOUT_SECS,
            f64::from(u32::try_from(email::CLAIM_TAKEOVER_AFTER_SECS).unwrap())
        );
    }

    #[test]
    fn role_and_label_strings_are_stable() {
        assert_eq!(ROLE, "mail-worker");
        assert_eq!(LOG_LABEL, "mail worker");
    }

    #[test]
    fn carrier_is_extracted_from_payload_telemetry() {
        let payload = serde_json::json!({
            "template": "password_reset",
            "deliveryKey": "dk-1",
            "telemetry": {
                "request_id": "req-1",
                "correlation_id": "corr-1",
                "trace": {"traceparent": "00-abc-def-01"}
            }
        });
        let carrier = telemetry_carrier_from_payload(&payload).unwrap();
        assert_eq!(carrier.request_id.as_deref(), Some("req-1"));
        assert_eq!(carrier.correlation_id.as_deref(), Some("corr-1"));
        let trace = carrier.trace.unwrap();
        assert_eq!(trace.get("traceparent").map(String::as_str), Some("00-abc-def-01"));
    }

    #[test]
    fn missing_null_or_malformed_carrier_degrades_to_none() {
        assert!(telemetry_carrier_from_payload(&serde_json::json!({})).is_none());
        assert!(telemetry_carrier_from_payload(&serde_json::json!({"telemetry": null})).is_none());
        // A wrong-shaped carrier cannot carry context; treat as none instead
        // of failing the job (TS optional-field semantics).
        assert!(telemetry_carrier_from_payload(&serde_json::json!({"telemetry": 42})).is_none());
    }

    fn job_with_payload(payload: serde_json::Value) -> Job {
        Job { id: Uuid::new_v4(), name: queue::EMAIL_SEND.to_owned(), payload }
    }

    fn password_reset_payload() -> serde_json::Value {
        serde_json::json!({
            "template": "password_reset",
            "to": "user@example.com",
            "resetUrl": "https://example.com/reset",
            "expiresAt": "2026-01-01T00:00:00Z",
            "deliveryKey": "dk-1"
        })
    }

    #[tokio::test]
    async fn handle_job_fails_malformed_payload_readably_before_any_send() {
        let worker = MailWorker::new(
            crate::once::testing::shared_clock(),
            Arc::new(MockLedger::claim_wins()),
            Arc::new(MockSender::default()),
        );

        let err = handle_job(&worker, job_with_payload(serde_json::json!({"nope": true})))
            .await
            .unwrap_err();

        assert!(matches!(err, MailJobError::InvalidJob(_)));
        assert!(err.to_string().contains("invalid email job payload"));
    }

    #[tokio::test]
    async fn handle_job_classifies_pending_as_retryable_failure() {
        let worker = MailWorker::new(
            crate::once::testing::shared_clock(),
            Arc::new(MockLedger::pending()),
            Arc::new(MockSender::default()),
        );

        let err =
            handle_job(&worker, job_with_payload(password_reset_payload())).await.unwrap_err();

        assert!(matches!(err, MailJobError::Pending(_)));
        assert!(err.to_string().contains("is pending on another worker"));
    }

    #[tokio::test]
    async fn handle_job_classifies_already_sent_as_ack_success() {
        let worker = MailWorker::new(
            crate::once::testing::shared_clock(),
            Arc::new(MockLedger::already_sent()),
            Arc::new(MockSender::default()),
        );

        handle_job(&worker, job_with_payload(password_reset_payload())).await.unwrap();
    }

    #[tokio::test]
    async fn handle_job_classifies_send_failure_as_retryable_after_rollback() {
        let worker = MailWorker::new(
            crate::once::testing::shared_clock(),
            Arc::new(MockLedger::claim_wins()),
            Arc::new(MockSender::failing()),
        );

        let err =
            handle_job(&worker, job_with_payload(password_reset_payload())).await.unwrap_err();

        assert!(matches!(err, MailJobError::Smtp(_)), "got {err:?}");
    }
}
