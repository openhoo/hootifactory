//! Hootifactory observability: tracing-based JSON logging with OpenTelemetry
//! OTLP export (traces/metrics/logs, opt-in), HTTP request instrumentation,
//! queue job instrumentation, and log metadata sanitization.
//!
//! Port of `packages/observability/src/*`. See `docs/ARCHITECTURE-RUST.md` §5.

pub mod constants;
mod correlation;
mod http;
pub mod layer;
pub mod log_format;
pub mod metrics;
pub mod otel_helpers;
mod queue;
pub mod runtime;
pub mod span;
pub mod types;

pub use correlation::{
    CorrelationContext, capture_telemetry_context, current_correlation_context,
    scalar_log_attributes, trusted_inbound_id, with_correlation_context, with_log_attributes,
    with_telemetry_context,
};
pub use http::{HttpTelemetry, InstrumentLayer, RouteHint};
pub use log_format::{
    attributes_for_sanitized_meta, error_for_meta, is_sensitive_log_key, key_words,
    safe_json_stringify, sanitize_for_json,
};
pub use metrics::{
    RegistryOutcome, RegistryRequestAttrs, instruments, record_registry_request, reset_instruments,
};
pub use otel_helpers::{
    base_http_attributes, default_http_route, endpoint_for, parse_key_value_list,
    status_code_for_error,
};
pub use queue::{instrument_queue_batch, instrument_queue_job};
pub use runtime::{
    current_service_log_context, force_flush_observability, init, shutdown_observability,
    subscriber_installed,
};
pub use types::{
    ObservabilityRuntime, OtelSettings, QueueBatchJob, QueueWorkStatus, ServiceRole, Signal,
    TelemetryContextCarrier,
};

/// Re-exported for downstream crates building on the layer.
pub use layer::ObservabilityLayer as Layer;

#[cfg(test)]
mod smoke_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sanitizer_masks_password_and_trailing_token_word() {
        let sanitized = sanitize_for_json(&json!({
            "password": "hunter2",
            "x-auth-token": "secret",
            "tokenCount": 5
        }));
        assert_eq!(sanitized["password"], json!("[redacted]"));
        assert_eq!(sanitized["x-auth-token"], json!("[redacted]"));
        assert_eq!(sanitized["tokenCount"], json!(5));
    }

    #[test]
    fn request_id_trust_rejects_header_injection() {
        assert!(trusted_inbound_id(Some("safe-id.1_2")).is_some());
        assert!(trusted_inbound_id(Some("bad id\r\nX-Evil: 1")).is_none());
        assert!(trusted_inbound_id(None).is_none());
    }

    #[test]
    fn route_grouping_matches_ts() {
        assert_eq!(default_http_route("/npm/acme/pkg"), "/npm/*");
        assert_eq!(default_http_route("/healthz"), "/healthz");
    }
}
