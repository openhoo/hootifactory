//! Shared vocabulary types (port of `packages/observability/src/types.ts`).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
/// Logical service role. TS accepted any string (`"api" | "scan-worker" | string`);
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServiceRole(Arc<str>);

impl ServiceRole {
    pub fn api() -> Self {
        Self(Arc::from("api"))
    }
    pub fn scan_worker() -> Self {
        Self(Arc::from("scan-worker"))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ServiceRole {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<String> for ServiceRole {
    fn from(value: String) -> Self {
        Self(Arc::from(value.as_str()))
    }
}

impl std::fmt::Display for ServiceRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// OTel signal selector (parity with TS `Signal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Traces,
    Metrics,
    Logs,
}

impl Signal {
    /// Path suffix appended to a shared OTLP endpoint.
    pub fn v1_path(self) -> &'static str {
        match self {
            Signal::Traces => "/v1/traces",
            Signal::Metrics => "/v1/metrics",
            Signal::Logs => "/v1/logs",
        }
    }
}

pub type LogAttributeValue = serde_json::Value;
pub type ScalarAttributes = HashMap<String, LogAttributeValue>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueWorkStatus {
    Succeeded,
    Failed,
}

impl QueueWorkStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueWorkStatus::Succeeded => "succeeded",
            QueueWorkStatus::Failed => "failed",
        }
    }
}

/// Carrier produced by [`crate::correlation::capture_telemetry_context`] and
/// consumed by [`crate::correlation::with_telemetry_context`] (issue #341 port).
#[derive(Debug, Clone, Default)]
pub struct TelemetryContextCarrier {
    pub trace: Option<HashMap<String, String>>,
    pub request_id: Option<String>,
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct QueueBatchJob {
    pub id: String,
    pub name: Option<String>,
}

/// Runtime handle returned by [`crate::init`]. Mirrors TS `ObservabilityRuntime`.
#[derive(Clone)]
pub struct ObservabilityRuntime {
    /// True when OTEL is disabled (dev/test default): exporters were skipped
    /// and shutdown/flush are no-ops. JSON logging still works.
    pub disabled: bool,
    shutdown: Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>,
    force_flush: Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>,
}

impl fmt::Debug for ObservabilityRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservabilityRuntime")
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

impl ObservabilityRuntime {
    pub fn new(
        disabled: bool,
        shutdown: impl Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static,
        force_flush: impl Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static,
    ) -> Self {
        Self { disabled, shutdown: Arc::new(shutdown), force_flush: Arc::new(force_flush) }
    }

    pub fn no_op(disabled: bool) -> Self {
        Self::new(disabled, || Box::pin(async {}), || Box::pin(async {}))
    }

    pub async fn shutdown(&self) {
        (self.shutdown)().await;
    }

    pub async fn force_flush(&self) {
        (self.force_flush)().await;
    }
}

/// Per-signal exporter configuration resolved from env during init.
#[derive(Debug, Clone, Default)]
pub struct OtelSettings {
    pub sdk_disabled: bool,
    pub service_name: String,
    pub service_version: String,
    pub resource_attributes: Vec<(String, String)>,
    pub deployment_environment: String,
    pub service_role: String,
    pub instance_id: String,
    pub headers: Vec<(String, String)>,
    pub trace_endpoint: Option<String>,
    pub metric_endpoint: Option<String>,
    pub log_endpoint: Option<String>,
    pub shared_endpoint: Option<String>,
    pub metric_export_interval_ms: u64,
}
