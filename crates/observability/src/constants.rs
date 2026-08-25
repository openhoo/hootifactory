//! Shared constants mirroring `packages/observability/src/constants.ts` and the
//! metric/header names inlined across the TS observability package.

/// OpenTelemetry instrumentation scope name (parity with TS `INSTRUMENTATION_NAME`).
pub const INSTRUMENTATION_NAME: &str = "hootifactory";

pub const REDACTED: &str = "[redacted]";
pub const CIRCULAR: &str = "[Circular]";
pub const TRUNCATED: &str = "[Truncated]";

pub const MAX_META_ATTRIBUTES: usize = 32;
pub const MAX_META_ATTRIBUTE_LENGTH: usize = 4096;
pub const MAX_JSON_DEPTH: usize = 6;

// Metric instrument names (semantic-conventions + registry-specific).
pub const METRIC_HTTP_SERVER_ACTIVE_REQUESTS: &str = "http.server.active_requests";
pub const METRIC_HTTP_SERVER_REQUESTS: &str = "http.server.requests";
pub const METRIC_HTTP_SERVER_REQUEST_DURATION: &str = "http.server.request.duration";
pub const METRIC_REGISTRY_SERVER_REQUESTS: &str = "registry.server.requests";
pub const METRIC_QUEUE_JOBS_ACTIVE: &str = "queue.jobs.active";
pub const METRIC_QUEUE_JOBS_PROCESSED: &str = "queue.jobs.processed";
pub const METRIC_QUEUE_JOB_DURATION: &str = "queue.job.duration";
pub const METRIC_QUEUE_BATCHES_PROCESSED: &str = "queue.batches.processed";
pub const METRIC_QUEUE_BATCH_DURATION: &str = "queue.batch.duration";
pub const METRIC_QUEUE_BATCH_SIZE: &str = "queue.batch.size";

pub const ATTR_HTTP_REQUEST_METHOD: &str = "http.request.method";
pub const ATTR_HTTP_RESPONSE_STATUS_CODE: &str = "http.response.status_code";
pub const ATTR_URL_SCHEME: &str = "url.scheme";
pub const ATTR_URL_PATH: &str = "url.path";
pub const ATTR_SERVER_ADDRESS: &str = "server.address";
pub const ATTR_HTTP_ROUTE: &str = "http.route";

pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
pub const HEADER_TRACEPARENT: &str = "traceparent";

/// Trusted inbound correlation id shape (`INBOUND_CORRELATION_ID_PATTERN` in http.ts).
pub const INBOUND_CORRELATION_ID_PATTERN: &str = r"^[A-Za-z0-9._-]{1,128}$";

/// Special tracing span field carrying the OTel span name the layer should use
/// for the corresponding OpenTelemetry span. Consumed by the layer so it never
/// reaches console output.
pub const FIELD_OTEL_SPAN_NAME: &str = "otel.span_name";

/// Task-local marker set by `with_telemetry_context`: raw W3C traceparent
/// string used as the remote parent of the first root span created inside.
pub const REMOTE_PARENT_KEY: &str = "remote_parent";

pub const MESSAGING_SYSTEM_PG_BOSS: &str = "pg-boss";
