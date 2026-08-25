//! Metric instruments — port of `packages/observability/src/metrics.ts`.
//!
//! Instruments bind to the global OpenTelemetry meter lazily and are memoized.
//! Without `init` (or when OTEL is disabled) the global provider is the
//! no-op one, so every recording call below degrades to a no-op naturally —
//! exactly like the TS implementation.

use std::sync::{LazyLock, Mutex};

use opentelemetry::InstrumentationScope;
use opentelemetry::metrics::{Counter, Histogram, Meter, UpDownCounter};

use crate::constants::{
    ATTR_HTTP_REQUEST_METHOD, ATTR_HTTP_RESPONSE_STATUS_CODE, INSTRUMENTATION_NAME,
    METRIC_HTTP_SERVER_ACTIVE_REQUESTS, METRIC_HTTP_SERVER_REQUEST_DURATION,
    METRIC_HTTP_SERVER_REQUESTS, METRIC_QUEUE_BATCH_DURATION, METRIC_QUEUE_BATCH_SIZE,
    METRIC_QUEUE_BATCHES_PROCESSED, METRIC_QUEUE_JOB_DURATION, METRIC_QUEUE_JOBS_ACTIVE,
    METRIC_QUEUE_JOBS_PROCESSED, METRIC_REGISTRY_SERVER_REQUESTS,
};

/// Full instrument set (parity with TS `MetricInstruments`).
pub struct MetricInstruments {
    pub http_active_requests: UpDownCounter<i64>,
    pub http_requests: Counter<u64>,
    pub http_request_duration: Histogram<f64>,
    pub registry_requests: Counter<u64>,
    pub queue_active_jobs: UpDownCounter<i64>,
    pub queue_jobs: Counter<u64>,
    pub queue_job_duration: Histogram<f64>,
    pub queue_batches: Counter<u64>,
    pub queue_batch_duration: Histogram<f64>,
    pub queue_batch_size: Histogram<u64>,
}

impl std::fmt::Debug for MetricInstruments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricInstruments").finish_non_exhaustive()
    }
}

fn build_instruments(meter: &Meter) -> MetricInstruments {
    let http_active_requests = meter
        .i64_up_down_counter(METRIC_HTTP_SERVER_ACTIVE_REQUESTS)
        .with_description("Active inbound HTTP requests.")
        .with_unit("{request}")
        .build();
    let http_requests = meter
        .u64_counter(METRIC_HTTP_SERVER_REQUESTS)
        .with_description("Inbound HTTP requests.")
        .with_unit("{request}")
        .build();
    let http_request_duration = meter
        .f64_histogram(METRIC_HTTP_SERVER_REQUEST_DURATION)
        .with_description("Inbound HTTP request duration.")
        .with_unit("s")
        .build();
    let registry_requests = meter
        .u64_counter(METRIC_REGISTRY_SERVER_REQUESTS)
        .with_description("Registry dispatch requests by registry module and outcome.")
        .with_unit("{request}")
        .build();
    let queue_active_jobs = meter
        .i64_up_down_counter(METRIC_QUEUE_JOBS_ACTIVE)
        .with_description("Queue jobs currently being processed by workers.")
        .with_unit("{job}")
        .build();
    let queue_jobs = meter
        .u64_counter(METRIC_QUEUE_JOBS_PROCESSED)
        .with_description("Queue jobs processed by workers.")
        .with_unit("{job}")
        .build();
    let queue_job_duration = meter
        .f64_histogram(METRIC_QUEUE_JOB_DURATION)
        .with_description("Queue job processing duration.")
        .with_unit("s")
        .build();
    let queue_batches = meter
        .u64_counter(METRIC_QUEUE_BATCHES_PROCESSED)
        .with_description("Queue batches processed by workers.")
        .with_unit("{batch}")
        .build();
    let queue_batch_duration = meter
        .f64_histogram(METRIC_QUEUE_BATCH_DURATION)
        .with_description("Queue batch processing duration.")
        .with_unit("s")
        .build();
    let queue_batch_size = meter
        .u64_histogram(METRIC_QUEUE_BATCH_SIZE)
        .with_description("Queue batch size observed by workers.")
        .with_unit("{job}")
        .build();
    MetricInstruments {
        http_active_requests,
        http_requests,
        http_request_duration,
        registry_requests,
        queue_active_jobs,
        queue_jobs,
        queue_job_duration,
        queue_batches,
        queue_batch_duration,
        queue_batch_size,
    }
}

static INSTRUMENTS: LazyLock<Mutex<Option<std::sync::Arc<MetricInstruments>>>> =
    LazyLock::new(|| Mutex::new(None));

/// Memoized instrument set bound to the current global meter provider.
/// Call [`reset_instruments`] after installing a real provider so counters
/// re-bind (mirrors TS `resetInstruments` in runtime init).
pub fn instruments() -> std::sync::Arc<MetricInstruments> {
    let mut guard = match INSTRUMENTS.lock() {
        Ok(guard) => guard,
        // A previous holder panicked while holding the lock; proceed with a
        // fresh (possibly duplicate) instrument set rather than poisoning
        // every subsequent metric call site.
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(instruments) = guard.clone() {
        return instruments;
    }
    let version = crate::runtime::service_version();
    let meter = opentelemetry::global::meter_with_scope(
        InstrumentationScope::builder(INSTRUMENTATION_NAME)
            .with_version(version)
            .with_schema_url("https://opentelemetry.io/schemas/1.26.0")
            .build(),
    );
    let shared = std::sync::Arc::new(build_instruments(&meter));
    *guard = Some(shared.clone());
    shared
}

/// Drop the memoized set so the next [`instruments()`] call re-binds to the
/// then-current global meter provider.
pub fn reset_instruments() {
    if let Ok(mut guard) = INSTRUMENTS.lock() {
        *guard = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryOutcome {
    Ok,
    Denied,
    Error,
}

impl RegistryOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistryOutcome::Ok => "ok",
            RegistryOutcome::Denied => "denied",
            RegistryOutcome::Error => "error",
        }
    }
}

/// Attribute tuple for a registry request counter increment. Optional
/// handler/route entries are omitted entirely when absent (TS spread parity).
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryRequestAttrs {
    pub method: String,
    pub module_id: String,
    pub repo_kind: String,
    pub handler: Option<String>,
    pub route: Option<String>,
    pub status_code: u16,
    pub outcome: RegistryOutcome,
}

/// Build the ordered attribute list for `record_registry_request`; pure so it
/// can be unit-tested without an OTEL pipeline.
pub(crate) fn registry_request_attr_pairs(
    attrs: &RegistryRequestAttrs,
) -> Vec<(&'static str, String)> {
    let mut pairs = vec![
        (ATTR_HTTP_REQUEST_METHOD, attrs.method.clone()),
        (ATTR_HTTP_RESPONSE_STATUS_CODE, attrs.status_code.to_string()),
        ("registry.module.id", attrs.module_id.clone()),
        ("registry.repository.kind", attrs.repo_kind.clone()),
    ];
    if let Some(handler) = &attrs.handler {
        pairs.push(("registry.handler", handler.clone()));
    }
    if let Some(route) = &attrs.route {
        pairs.push(("registry.route", route.clone()));
    }
    pairs.push(("registry.outcome", attrs.outcome.as_str().to_string()));
    pairs
}

/// Increment `registry.server.requests` by one with normalized attributes
/// (`recordRegistryRequest`). No-op without an installed meter provider.
pub fn record_registry_request(attrs: RegistryRequestAttrs) {
    let pairs = registry_request_attr_pairs(&attrs);
    instruments().registry_requests.add(
        1,
        &pairs.iter().map(|(k, v)| opentelemetry::KeyValue::new(*k, v.clone())).collect::<Vec<_>>(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_registry_request_attributes() {
        let pairs = registry_request_attr_pairs(&RegistryRequestAttrs {
            method: "GET".into(),
            module_id: "npm".into(),
            repo_kind: "proxy".into(),
            handler: Some("manifest".into()),
            route: Some("/v2/:org/:repo/manifests/:reference".into()),
            status_code: 200,
            outcome: RegistryOutcome::Ok,
        });
        assert_eq!(
            pairs,
            vec![
                ("http.request.method", "GET".to_string()),
                ("http.response.status_code", "200".to_string()),
                ("registry.module.id", "npm".to_string()),
                ("registry.repository.kind", "proxy".to_string()),
                ("registry.handler", "manifest".to_string()),
                ("registry.route", "/v2/:org/:repo/manifests/:reference".to_string()),
                ("registry.outcome", "ok".to_string()),
            ]
        );
    }

    #[test]
    fn omits_optional_handler_and_route_when_absent() {
        let pairs = registry_request_attr_pairs(&RegistryRequestAttrs {
            method: "POST".into(),
            module_id: "oci".into(),
            repo_kind: "oci".into(),
            handler: None,
            route: None,
            status_code: 403,
            outcome: RegistryOutcome::Denied,
        });
        assert!(!pairs.iter().any(|(k, _)| *k == "registry.handler"));
        assert!(!pairs.iter().any(|(k, _)| *k == "registry.route"));
        assert_eq!(pairs.len(), 5);
        assert_eq!(pairs[4], ("registry.outcome", "denied".to_string()));
    }

    #[test]
    fn reset_clears_memoization() {
        // Safe against the no-op provider: only memoization behavior asserted.
        let first = instruments();
        assert!(std::sync::Arc::ptr_eq(&first, &instruments()));
        reset_instruments();
        let second = instruments();
        assert!(!std::sync::Arc::ptr_eq(&first, &second));
    }
}
