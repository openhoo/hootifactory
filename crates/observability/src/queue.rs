//! Queue job/batch instrumentation — port of `packages/observability/src/queue.ts`.
//!
//! Wraps worker closures in CONSUMER spans, restores producer telemetry
//! context from carriers (`withTelemetryContext`, issue #341), and records
//! `queue.*` metrics (no-ops without an installed meter provider).

use serde_json::Value;
use tracing::Instrument;

use crate::constants::MESSAGING_SYSTEM_PG_BOSS;
use crate::correlation::with_telemetry_context;
use crate::metrics::instruments;
use crate::otel_helpers::{elapsed_ms, now};
use crate::types::{QueueBatchJob, QueueWorkStatus, TelemetryContextCarrier};

fn queue_base_attributes(queue: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("messaging.system", Value::String(MESSAGING_SYSTEM_PG_BOSS.to_string())),
        ("messaging.destination.name", Value::String(queue.to_string())),
    ]
}

fn dest_kv(queue: &str) -> opentelemetry::KeyValue {
    opentelemetry::KeyValue::new("messaging.destination.name", queue.to_string())
}

/// Instrument a single queue job (`instrumentQueueJob`). The handler returns
/// `Result`; failures flip metrics and the final log line.
pub async fn instrument_queue_job<T, E, F>(
    queue: &str,
    carrier: Option<TelemetryContextCarrier>,
    attributes: Vec<(&'static str, Value)>,
    handler: F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let queue_owned = queue.to_string();

    let mut carrier = carrier.unwrap_or_default();
    let request_id = carrier.request_id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let correlation_id = carrier.correlation_id.clone().unwrap_or_else(|| request_id.clone());
    carrier.correlation_id = Some(correlation_id.clone());
    carrier.request_id = Some(request_id.clone());

    let mut base = queue_base_attributes(&queue_owned);
    base.push(("messaging.operation.name", Value::String("process".to_string())));
    base.extend(attributes);
    let job_id = base
        .iter()
        .find(|(key, _)| *key == "messaging.message.id")
        .and_then(|(_, value)| value.as_str())
        .map(str::to_string);

    let otel_span_name = format!("{queue_owned} process");
    instruments().queue_active_jobs.add(1, &[dest_kv(&queue_owned)]);
    let started = now();

    let req_id = carrier.request_id.clone().unwrap_or_default();
    let corr_id = carrier.correlation_id.clone().unwrap_or_default();

    let work = async move {
        let span = tracing::info_span!(
            "queue_job",
            otel.span_kind = "consumer",
            otel.span_name = %otel_span_name,
            messaging.system = MESSAGING_SYSTEM_PG_BOSS,
            "messaging.destination.name" = %queue_owned,
            "messaging.message.id" = tracing::field::Empty,
            request_id = %req_id,
            correlation_id = %corr_id,
        );
        if let Some(id) = &job_id {
            span.record("messaging.message.id", id.as_str());
        }
        async move {
            tracing::debug!(target: "observability::queue",
                msg = "queue job started", queue = %queue_owned);
            let result = handler.await;
            instruments().queue_active_jobs.add(-1, &[dest_kv(&queue_owned)]);
            match &result {
                Ok(_) => {
                    finalize_job_metrics(&queue_owned, &started, QueueWorkStatus::Succeeded);
                    tracing::info!(target: "observability::queue",
                        msg = "queue job completed", queue = %queue_owned,
                        durationMs = elapsed_ms(started));
                }
                Err(err) => {
                    finalize_job_metrics(&queue_owned, &started, QueueWorkStatus::Failed);
                    tracing::error!(target: "observability::queue",
                        msg = "queue job failed", queue = %queue_owned,
                        durationMs = elapsed_ms(started),
                        error_message = %err);
                }
            }
            result
        }
        .instrument(span)
        .await
    };

    with_telemetry_context(Some(carrier), work).await
}

/// Instrument a batch of jobs processed together (`instrumentQueueBatch`).
pub async fn instrument_queue_batch<T, E, F>(
    queue: &str,
    jobs: &[QueueBatchJob],
    handler: F,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let queue_owned = queue.to_string();
    let started = now();
    let job_count = jobs.len();
    let first_job_id = jobs.first().map(|job| job.id.clone());
    let otel_span_name = format!("{queue_owned} batch");

    let work = async {
        let span = tracing::info_span!(
            "queue_batch",
            otel.span_kind = "consumer",
            otel.span_name = %otel_span_name,
            messaging.system = MESSAGING_SYSTEM_PG_BOSS,
            "messaging.destination.name" = %queue_owned,
            "messaging.batch.message_count" = job_count as i64,
            "messaging.message.id" = first_job_id.as_deref().unwrap_or(""),
        );
        async move {
            tracing::debug!(target: "observability::queue",
                msg = "queue batch received", queue = %queue_owned,
                jobCount = job_count as i64);
            let result = handler.await;
            match &result {
                Ok(_) => {
                    finalize_batch_metrics(
                        &queue_owned,
                        &started,
                        QueueWorkStatus::Succeeded,
                        job_count,
                    );
                    tracing::debug!(target: "observability::queue",
                        msg = "queue batch completed", queue = %queue_owned,
                        durationMs = elapsed_ms(started));
                }
                Err(err) => {
                    finalize_batch_metrics(
                        &queue_owned,
                        &started,
                        QueueWorkStatus::Failed,
                        job_count,
                    );
                    tracing::error!(target: "observability::queue",
                        msg = "queue batch failed", queue = %queue_owned,
                        durationMs = elapsed_ms(started), error_message = %err);
                }
            }
            result
        }
        .instrument(span)
        .await
    };
    work.await
}

fn status_kvs(queue: &str, status: QueueWorkStatus) -> [opentelemetry::KeyValue; 2] {
    [dest_kv(queue), opentelemetry::KeyValue::new("queue.status", status.as_str())]
}

fn finalize_job_metrics(
    queue: &str,
    started: &crate::otel_helpers::Started,
    status: QueueWorkStatus,
) {
    let duration_seconds = started.0.elapsed().as_secs_f64();
    instruments().queue_jobs.add(1, &status_kvs(queue, status));
    instruments().queue_job_duration.record(duration_seconds, &status_kvs(queue, status));
}

fn finalize_batch_metrics(
    queue: &str,
    started: &crate::otel_helpers::Started,
    status: QueueWorkStatus,
    job_count: usize,
) {
    let duration_seconds = started.0.elapsed().as_secs_f64();
    instruments().queue_batches.add(1, &status_kvs(queue, status));
    instruments().queue_batch_duration.record(duration_seconds, &status_kvs(queue, status));
    instruments().queue_batch_size.record(job_count as u64, &[dest_kv(queue)]);
}
