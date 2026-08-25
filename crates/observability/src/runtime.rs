//! Runtime bootstrap — port of `packages/observability/src/runtime.ts`.
//!
//! `init` installs the JSON console layer (+ env-filter), optionally builds
//! OTLP tracer/meter/logger providers from env, and returns the
//! [`ObservabilityRuntime`] handle. Idempotent: a second call returns the
//! already-installed runtime.

use std::sync::Mutex;

use opentelemetry::KeyValue;
use opentelemetry::propagation::TextMapCompositePropagator;
use opentelemetry_otlp::tonic_types::metadata::MetadataMap;
use opentelemetry_otlp::{
    LogExporter, MetricExporter, SpanExporter, WithExportConfig, WithTonicConfig,
};
use opentelemetry_sdk::{
    Resource,
    logs::{BatchLogProcessor, SdkLoggerProvider},
    metrics::{PeriodicReader, SdkMeterProvider},
    trace::{BatchSpanProcessor, SdkTracerProvider},
};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::layer::{ObservabilityLayer, set_otel_logs_enabled, set_service_log_context};
use crate::metrics::reset_instruments;
use crate::otel_helpers::{endpoint_for, parse_key_value_list};
use crate::types::{ObservabilityRuntime, OtelSettings, ServiceRole, Signal};

/// Process-wide memoized runtime handle (TS `runtime` module singleton).
static RUNTIME: Mutex<Option<ObservabilityRuntime>> = Mutex::new(None);
/// Version reported for the instrumentation scope and `service.version`.
pub(crate) fn service_version() -> String {
    SERVICE_VERSION_CACHE
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_else(|| "0.0.0".to_string())
}

/// Resolve exporter settings from the validated environment (`OtelSettings`).
pub fn otel_settings_from_env(
    role: &ServiceRole,
    service_name: Option<&str>,
    otel: &config::OtelConfig,
    node_env: config::NodeEnv,
) -> OtelSettings {
    let service_name = service_name
        .map(str::to_string)
        .or_else(|| otel.service_name.clone())
        .unwrap_or_else(|| format!("hootifactory-{role}"));
    let instance_id =
        std::env::var("HOSTNAME").unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
    OtelSettings {
        sdk_disabled: otel.sdk_disabled,
        service_name,
        service_version: otel.service_version.clone(),
        resource_attributes: parse_key_value_list(&otel.resource_attributes),
        deployment_environment: node_env.as_str().to_string(),
        service_role: role.to_string(),
        instance_id,
        headers: parse_key_value_list(&otel.headers),
        trace_endpoint: otel.otlp_traces_endpoint.clone(),
        metric_endpoint: otel.otlp_metrics_endpoint.clone(),
        log_endpoint: otel.otlp_logs_endpoint.clone(),
        shared_endpoint: otel.otlp_endpoint.clone(),
        metric_export_interval_ms: otel.metric_export_interval_ms,
    }
}

/// Build the OTel Resource from resolved settings.
fn build_resource(settings: &OtelSettings) -> Resource {
    let mut attrs = vec![
        KeyValue::new("service.name", settings.service_name.clone()),
        KeyValue::new("service.version", settings.service_version.clone()),
        KeyValue::new("deployment.environment.name", settings.deployment_environment.clone()),
        KeyValue::new("service.instance.id", settings.instance_id.clone()),
        KeyValue::new("service.role", settings.service_role.clone()),
    ];
    for (key, value) in &settings.resource_attributes {
        attrs.push(KeyValue::new(key.clone(), value.clone()));
    }
    Resource::builder_empty().with_attributes(attrs).build()
}

/// Convert `key=value` OTLP headers into tonic gRPC metadata. Entries that
/// cannot be represented as HTTP header values are skipped (they could never
/// be transmitted).
fn headers_to_metadata(headers: &[(String, String)]) -> MetadataMap {
    let mut map = axum::http::HeaderMap::new();
    for (key, value) in headers {
        match (key.parse::<axum::http::HeaderName>(), axum::http::HeaderValue::from_str(value)) {
            (Ok(name), Ok(value)) => {
                map.insert(name, value);
            }
            _ => eprintln!("observability: skipping invalid OTLP header key `{key}`"),
        }
    }
    MetadataMap::from_headers(map)
}

struct Providers {
    tracer: Option<SdkTracerProvider>,
    meter: Option<SdkMeterProvider>,
    logger: Option<SdkLoggerProvider>,
}

impl Providers {
    fn none() -> Self {
        Self { tracer: None, meter: None, logger: None }
    }

    async fn force_flush(&self) {
        if let Some(tracer) = &self.tracer {
            let _ = tracer.force_flush();
        }
        if let Some(meter) = &self.meter {
            let _ = meter.force_flush();
        }
        if let Some(logger) = &self.logger {
            let _ = logger.force_flush();
        }
    }

    async fn shutdown(self) {
        if let Some(logger) = self.logger {
            let _ = tokio::task::spawn_blocking(move || logger.shutdown()).await;
        }
        if let Some(meter) = self.meter {
            let _ = tokio::task::spawn_blocking(move || meter.shutdown()).await;
        }
        if let Some(tracer) = self.tracer {
            let _ = tokio::task::spawn_blocking(move || tracer.shutdown()).await;
        }
    }
}

fn build_providers(settings: &OtelSettings) -> Providers {
    let resource = build_resource(settings);
    let mut providers = Providers::none();

    if let Some(endpoint) = endpoint_for(settings, Signal::Traces) {
        match SpanExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_metadata(headers_to_metadata(&settings.headers))
            .build()
        {
            Ok(exporter) => {
                let provider = SdkTracerProvider::builder()
                    .with_resource(resource.clone())
                    .with_span_processor(BatchSpanProcessor::builder(exporter).build())
                    .build();
                opentelemetry::global::set_tracer_provider(provider.clone());
                providers.tracer = Some(provider);
            }
            Err(err) => {
                eprintln!("observability: failed to build OTLP trace exporter: {err}");
            }
        }
    }

    if let Some(endpoint) = endpoint_for(settings, Signal::Metrics) {
        match MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_metadata(headers_to_metadata(&settings.headers))
            .build()
        {
            Ok(exporter) => {
                let reader = PeriodicReader::builder(exporter)
                    .with_interval(std::time::Duration::from_millis(
                        settings.metric_export_interval_ms,
                    ))
                    .build();
                let provider = SdkMeterProvider::builder()
                    .with_resource(resource.clone())
                    .with_reader(reader)
                    .build();
                opentelemetry::global::set_meter_provider(provider.clone());
                providers.meter = Some(provider);
            }
            Err(err) => {
                eprintln!("observability: failed to build OTLP metric exporter: {err}");
            }
        }
    }

    if let Some(endpoint) = endpoint_for(settings, Signal::Logs) {
        match LogExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_metadata(headers_to_metadata(&settings.headers))
            .build()
        {
            Ok(exporter) => {
                let provider = SdkLoggerProvider::builder()
                    .with_resource(resource)
                    .with_log_processor(BatchLogProcessor::builder(exporter).build())
                    .build();
                crate::layer::set_otel_log_provider(provider.clone());
                providers.logger = Some(provider);
                set_otel_logs_enabled(true);
            }
            Err(err) => {
                eprintln!("observability: failed to build OTLP log exporter: {err}");
            }
        }
    }
    opentelemetry::global::set_text_map_propagator(TextMapCompositePropagator::new(vec![
        Box::new(opentelemetry_sdk::propagation::TraceContextPropagator::new()),
        Box::new(opentelemetry_sdk::propagation::BaggagePropagator::new()),
    ]));
    providers
}

fn install_subscriber(log_level: config::LogLevel) {
    let directive = match log_level {
        config::LogLevel::Silent => "off",
        level => level.as_str(),
    };
    let filter = EnvFilter::try_new(directive).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(ObservabilityLayer)
        // A second init keeps the first subscriber (TS runtime memoization).
        .init();
}

/// Install observability for the process (port of `initializeObservability`).
///
/// JSON console logging always installs; OpenTelemetry exporters install only
/// when `OTEL_SDK_DISABLED=false` and at least one signal has an endpoint.
pub fn init(
    role: ServiceRole,
    service_name: Option<&str>,
    env: &config::Env,
) -> ObservabilityRuntime {
    set_service_log_context(crate::layer::ServiceLogContext {
        service_name: service_name
            .map(str::to_string)
            .or_else(|| env.otel.service_name.clone())
            .unwrap_or_else(|| format!("hootifactory-{role}")),
        service_role: role.to_string(),
    });
    // Cache the effective version once; instrumentation scopes read it.
    let version = env.otel.service_version.clone();
    if let Ok(mut cache) = SERVICE_VERSION_CACHE.lock() {
        *cache = Some(version);
    }

    let mut guard = match RUNTIME.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(existing) = guard.as_ref() {
        return existing.clone();
    }

    let settings = otel_settings_from_env(&role, service_name, &env.otel, env.node_env);

    install_subscriber(env.log_level);

    let runtime = if settings.sdk_disabled {
        ObservabilityRuntime::no_op(true)
    } else {
        let providers = build_providers(&settings);
        reset_instruments();
        let handles = ProviderHandles {
            tracer: providers.tracer.clone(),
            meter: providers.meter.clone(),
            logger: providers.logger.clone(),
        };
        ObservabilityRuntime::new(
            false,
            {
                let handles = handles.clone();
                move || {
                    let providers = handles.as_providers();
                    Box::pin(async move { providers.shutdown().await })
                }
            },
            move || {
                let providers = handles.as_providers();
                Box::pin(async move { providers.force_flush().await })
            },
        )
    };

    *guard = Some(runtime.clone());
    runtime
}
static SERVICE_VERSION_CACHE: Mutex<Option<String>> = Mutex::new(None);
#[derive(Debug, Clone)]
struct ProviderHandles {
    tracer: Option<SdkTracerProvider>,
    meter: Option<SdkMeterProvider>,
    logger: Option<SdkLoggerProvider>,
}

impl ProviderHandles {
    fn as_providers(&self) -> Providers {
        Providers {
            tracer: self.tracer.clone(),
            meter: self.meter.clone(),
            logger: self.logger.clone(),
        }
    }
}

/// Global helpers mirroring `forceFlushObservability` / `shutdownObservability`.
pub async fn force_flush_observability() {
    let handle = RUNTIME.lock().ok().and_then(|guard| guard.clone());
    if let Some(runtime) = handle {
        runtime.force_flush().await;
    }
}

pub async fn shutdown_observability() {
    let runtime = RUNTIME.lock().ok().and_then(|mut guard| guard.take());
    if let Some(runtime) = runtime {
        runtime.shutdown().await;
    }
    set_otel_logs_enabled(false);
    crate::layer::clear_otel_log_provider();
    reset_instruments();
    if let Ok(mut cache) = SERVICE_VERSION_CACHE.lock() {
        *cache = None;
    }
}

pub fn current_service_log_context() -> Option<crate::layer::ServiceLogContext> {
    crate::layer::current_service_log_context().cloned()
}

/// Whether a global tracing subscriber was installed by this module.
pub fn subscriber_installed() -> bool {
    tracing::dispatcher::get_default(|dispatch| {
        dispatch.downcast_ref::<tracing_subscriber::Registry>().is_some()
    })
}
