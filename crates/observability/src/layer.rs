//! Custom tracing subscriber layer: JSON console logging with exact
//! Hootifactory line parity (`t,level,msg,service_name/service_role,
//! request_id/correlation_id,trace_id/span_id,error_name/error_message,meta`)
//! plus an OpenTelemetry span bridge and optional OTLP log emission.
//!
//! Parenting model: spans created while another span is entered on the same
//! thread nest beneath it (the same assumption `tracing_subscriber`'s fmt
//! layer makes under tokio). Root spans may inherit a remote W3C parent via
//! the task-local marker set by [`crate::correlation::with_telemetry_context`].

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::SystemTime;

use opentelemetry::Context;
use opentelemetry::global::BoxedSpan;
use opentelemetry::trace::{TraceContextExt, Tracer};
use opentelemetry_sdk::logs::SdkLoggerProvider;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Id, Level, Metadata, Subscriber};
use tracing_subscriber::Layer as TracingLayer;
use tracing_subscriber::layer::Context as LayerContext;

use crate::constants::FIELD_OTEL_SPAN_NAME;
use crate::log_format::{
    attributes_for_sanitized_meta, error_for_meta, safe_json_stringify, sanitize_for_json,
};

/// Service identity attached to every console line (`ServiceLogContext`).
#[derive(Debug, Clone)]
pub struct ServiceLogContext {
    pub service_name: String,
    pub service_role: String,
}

static SERVICE_LOG_CONTEXT: OnceLock<ServiceLogContext> = OnceLock::new();

pub(crate) fn set_service_log_context(context: ServiceLogContext) {
    let _ = SERVICE_LOG_CONTEXT.set(context);
}

pub fn current_service_log_context() -> Option<&'static ServiceLogContext> {
    SERVICE_LOG_CONTEXT.get()
}

static OTEL_LOGS_ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_otel_logs_enabled(enabled: bool) {
    OTEL_LOGS_ENABLED.store(enabled, Ordering::Release);
}

/// Fields captured for a live tracing span plus its OpenTelemetry twin.
/// The global tracer hands out non-`Clone` spans, so the immutable
/// `SpanContext` is stored alongside for id propagation (log lines, carriers).
struct SpanState {
    fields: Map<String, Value>,
    otel_span: Option<BoxedSpan>,
    span_context: Option<opentelemetry::trace::SpanContext>,
}

/// One registered span: shared cell so late mutation (records, close) reaches
/// every holder of the id.
type SpanEntry = Arc<Mutex<Option<SpanState>>>;
/// Id-keyed registry of live spans.
type SpanRegistryMap = HashMap<Id, SpanEntry>;

static SPAN_REGISTRY: LazyLock<Mutex<SpanRegistryMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

thread_local! {
    static SPAN_STACK: RefCell<Vec<Id>> = const { RefCell::new(Vec::new()) };
}

/// Record an HTTP response outcome onto the span's OpenTelemetry twin:
/// refresh `http.route`, and mark >= 500 responses as error status
/// (parity with http.ts setStatusCode + setStatus).
pub(crate) fn note_http_response(id: &Id, status: u16, route: &str) {
    mutate_span_state(id, |state| {
        state.fields.insert("http.response.status_code".to_string(), Value::from(status));
        if let Some(span) = state.otel_span.as_mut() {
            use opentelemetry::trace::Span as _;
            span.set_attribute(opentelemetry::KeyValue::new("http.route", route.to_string()));
            if status >= 500 {
                span.set_status(opentelemetry::trace::Status::error(format!("HTTP {status}")));
            }
        }
    });
}

fn registry_entry(id: &Id) -> Option<SpanEntry> {
    SPAN_REGISTRY.lock().ok()?.get(id).cloned()
}
/// Span context of the nearest enclosing OpenTelemetry span (for
/// propagation capture).
pub(crate) fn current_otel_span_context() -> Option<opentelemetry::trace::SpanContext> {
    let stack = SPAN_STACK.with(|stack| stack.borrow_mut().clone());
    for id in stack.iter().rev() {
        if let Some(entry) = registry_entry(id)
            && let Ok(guard) = entry.lock()
            && let Some(state) = guard.as_ref()
            && let Some(span_context) = &state.span_context
        {
            return Some(span_context.clone());
        }
    }
    None
}

/// Apply a mutation to one span's state (e.g. HTTP status recording).
fn mutate_span_state<T>(id: &Id, f: impl FnOnce(&mut SpanState) -> T) -> Option<T> {
    let entry = registry_entry(id)?;
    let mut guard = match entry.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    Some(f(guard.as_mut()?))
}

struct FieldCollector {
    fields: Map<String, Value>,
}

impl FieldCollector {
    fn insert(&mut self, name: &str, value: Value) {
        self.fields.insert(name.to_string(), value);
    }
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field.name(), Value::String(format!("{value:?}")));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field.name(), Value::String(value.to_string()));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field.name(), Value::Bool(value));
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field.name(), Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field.name(), Value::from(value));
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(
            field.name(),
            serde_json::Number::from_f64(value).map(Value::Number).unwrap_or(Value::Null),
        );
    }
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field.name(), Value::String(value.to_string()));
    }
}

fn collect_fields(values: &tracing::field::ValueSet<'_>) -> Map<String, Value> {
    let mut collector = FieldCollector { fields: Map::new() };
    values.record(&mut collector);
    collector.fields
}

/// Map the optional `otel.span_kind` string field to an OTel SpanKind;
/// defaults to Internal for plain application spans.
fn span_kind_from_fields(fields: &Map<String, Value>) -> opentelemetry::trace::SpanKind {
    match fields.get("otel.span_kind").and_then(Value::as_str) {
        Some("server") => opentelemetry::trace::SpanKind::Server,
        Some("client") => opentelemetry::trace::SpanKind::Client,
        Some("producer") => opentelemetry::trace::SpanKind::Producer,
        Some("consumer") => opentelemetry::trace::SpanKind::Consumer,
        _ => opentelemetry::trace::SpanKind::Internal,
    }
}

/// Non-recording view of a stored `SpanContext`. The SDK span is not
/// `Clone`, so nested spans rebuild their parent context from this view;
/// `build_with_context` only consults the parent's span context (trace id,
/// flags, sampler input), so parenting and sampling are identical to using
/// the live span.
struct ParentSpanView(opentelemetry::trace::SpanContext);

impl opentelemetry::trace::Span for ParentSpanView {
    fn add_event_with_timestamp<T>(
        &mut self,
        _name: T,
        _timestamp: SystemTime,
        _attributes: Vec<opentelemetry::KeyValue>,
    ) where
        T: Into<std::borrow::Cow<'static, str>>,
    {
    }

    fn span_context(&self) -> &opentelemetry::trace::SpanContext {
        &self.0
    }

    fn is_recording(&self) -> bool {
        false
    }

    fn set_attribute(&mut self, _attribute: opentelemetry::KeyValue) {}

    fn set_status(&mut self, _status: opentelemetry::trace::Status) {}

    fn update_name<T>(&mut self, _new_name: T)
    where
        T: Into<std::borrow::Cow<'static, str>>,
    {
    }

    fn add_link(
        &mut self,
        _span_context: opentelemetry::trace::SpanContext,
        _attributes: Vec<opentelemetry::KeyValue>,
    ) {
    }

    fn end_with_timestamp(&mut self, _timestamp: SystemTime) {}
}

/// Public observability layer. Cloneable handle; install exactly once via
/// [`crate::runtime::init`].
#[derive(Debug, Clone, Default)]
pub struct ObservabilityLayer;

pub(crate) struct ScopeSnapshot {
    request_id: Option<String>,
    correlation_id: Option<String>,
    trace_id: Option<String>,
    span_id: Option<String>,
    span_context: Option<opentelemetry::trace::SpanContext>,
}

fn snapshot_scope(stack: &[Id]) -> ScopeSnapshot {
    let mut snap = ScopeSnapshot {
        request_id: None,
        correlation_id: None,
        trace_id: None,
        span_id: None,
        span_context: None,
    };
    for id in stack.iter().rev() {
        let Some(entry) = registry_entry(id) else { continue };
        let guard = match entry.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(state) = guard.as_ref() else { continue };
        if snap.request_id.is_none() {
            snap.request_id =
                state.fields.get("request_id").and_then(Value::as_str).map(str::to_string);
        }
        if snap.correlation_id.is_none() {
            snap.correlation_id =
                state.fields.get("correlation_id").and_then(Value::as_str).map(str::to_string);
        }
        if snap.span_context.is_none() {
            snap.span_context = state.span_context.clone();
            if let Some(sc) = &state.span_context
                && sc.is_valid()
            {
                snap.trace_id = Some(sc.trace_id().to_string());
                snap.span_id = Some(sc.span_id().to_string());
            }
        }
    }
    snap
}

/// Everything needed to render one console line; factored out for tests.
pub(crate) struct LineInput<'a> {
    pub timestamp: String,
    pub level: &'static str,
    pub message: String,
    pub service: Option<&'a ServiceLogContext>,
    pub scope: ScopeSnapshot,
    pub correlation_attrs: &'a [(String, Value)],
    pub event_fields: Map<String, Value>,
}

const SCOPE_ONLY_KEYS: [&str; 4] = ["request_id", "correlation_id", "trace_id", "span_id"];

pub(crate) fn assemble_line(input: LineInput<'_>) -> Value {
    let mut line = Map::new();
    line.insert("t".into(), Value::String(input.timestamp.clone()));
    line.insert("level".into(), Value::String(input.level.to_string()));
    line.insert("msg".into(), Value::String(input.message.clone()));
    if let Some(service) = input.service {
        line.insert("service_name".into(), Value::String(service.service_name.clone()));
        line.insert("service_role".into(), Value::String(service.service_role.clone()));
    }
    if let Some(request_id) = &input.scope.request_id {
        line.insert("request_id".into(), Value::String(request_id.clone()));
    }
    if let Some(correlation_id) = &input.scope.correlation_id {
        line.insert("correlation_id".into(), Value::String(correlation_id.clone()));
    }
    if let Some(trace_id) = &input.scope.trace_id {
        line.insert("trace_id".into(), Value::String(trace_id.clone()));
    }
    if let Some(span_id) = &input.scope.span_id {
        line.insert("span_id".into(), Value::String(span_id.clone()));
    }

    // Error hoisting: explicit event fields win, then meta.error objects.
    let mut meta_fields = input.event_fields;
    let error_from_field = |meta: &Map<String, Value>| -> Option<Value> {
        let name = meta.get("error_name").and_then(Value::as_str)?;
        let message = meta.get("error_message").and_then(Value::as_str)?;
        Some(serde_json::json!({"name": name, "message": message}))
    };
    let error =
        error_from_field(&meta_fields).or_else(|| meta_fields.values().find_map(error_for_meta));
    if let Some(error) = &error {
        if let Some(name) = error.get("name").and_then(Value::as_str) {
            line.insert("error_name".into(), Value::String(name.to_string()));
        }
        if let Some(message) = error.get("message").and_then(Value::as_str) {
            line.insert("error_message".into(), Value::String(message.to_string()));
        }
    }
    for key in ["error_name", "error_message"] {
        meta_fields.remove(key);
    }

    // Ambient correlation attributes spread onto the line verbatim.
    for (key, value) in input.correlation_attrs {
        line.insert(key.clone(), value.clone());
    }

    // Remaining fields become the sanitized meta object.
    let sanitized = sanitize_for_json(&Value::Object(meta_fields));
    let mut sanitized_map = match sanitized {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("value".into(), other);
            map
        }
    };
    for key in SCOPE_ONLY_KEYS {
        sanitized_map.remove(key);
    }
    if !sanitized_map.is_empty() {
        line.insert("meta".into(), Value::Object(sanitized_map));
    }
    Value::Object(line)
}

impl<S: Subscriber> TracingLayer<S> for ObservabilityLayer {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &Id,
        _ctx: LayerContext<'_, S>,
    ) {
        let fields = collect_fields(attrs.values());
        let otel_name =
            fields.get(FIELD_OTEL_SPAN_NAME).and_then(Value::as_str).map(str::to_string);
        let span_name: String =
            otel_name.clone().unwrap_or_else(|| attrs.metadata().name().to_string());

        let parent_stack_top = SPAN_STACK.with(|stack| stack.borrow().last().cloned());

        // Remote parent for root spans (queue consumers restoring carriers).
        let remote_parent = if parent_stack_top.is_none() {
            crate::correlation::take_current_remote_parent()
        } else {
            None
        };

        let parent_ctx = if let Some(parent_id) = &parent_stack_top {
            registry_entry(parent_id)
                .and_then(|entry| {
                    let guard = entry.lock().ok()?;
                    guard.as_ref()?.span_context.clone()
                })
                .map(|sc| Context::new().with_span(ParentSpanView(sc)))
        } else {
            None
        };

        let tracer = crate::otel_helpers::tracer();
        let base_ctx = match (&parent_ctx, &remote_parent) {
            (Some(ctx), _) => ctx.clone(),
            (None, Some(traceparent)) => extract_remote_context(traceparent),
            (None, None) => Context::new(),
        };

        // Build OTel attributes from scalar span fields.
        let otel_attrs: Vec<opentelemetry::KeyValue> = fields
            .iter()
            .filter(|(k, v)| {
                k.as_str() != FIELD_OTEL_SPAN_NAME
                    && matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_))
            })
            .map(|(k, v)| opentelemetry::KeyValue::new(k.clone(), value_to_otel(v)))
            .collect();
        let mut builder = tracer.span_builder(span_name);
        builder.span_kind = Some(span_kind_from_fields(&fields));
        builder.attributes = Some(otel_attrs);
        let otel_span = tracer.build_with_context(builder, &base_ctx);
        let span_context = {
            use opentelemetry::trace::Span as _;
            otel_span.span_context().clone()
        };

        let state =
            SpanState { fields, otel_span: Some(otel_span), span_context: Some(span_context) };
        if let Ok(mut registry) = SPAN_REGISTRY.lock() {
            registry.insert(id.clone(), Arc::new(Mutex::new(Some(state))));
        }
    }

    fn on_record(&self, span: &Id, values: &tracing::span::Record<'_>, _ctx: LayerContext<'_, S>) {
        let mut recorded = FieldCollector { fields: Map::new() };
        values.record(&mut recorded);
        let Some(entry) = registry_entry(span) else { return };
        let mut guard = match entry.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(state) = guard.as_mut() else { return };
        for (key, value) in recorded.fields {
            if matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
                && let Some(otel_span) = state.otel_span.as_mut()
            {
                use opentelemetry::trace::Span as _;
                otel_span.set_attribute(opentelemetry::KeyValue::new(
                    key.clone(),
                    value_to_otel(&value),
                ));
            }
            state.fields.insert(key, value);
        }
    }

    fn on_enter(&self, id: &Id, _ctx: LayerContext<'_, S>) {
        SPAN_STACK.with(|stack| {
            let mut stack = stack.borrow_mut();
            if stack.last() != Some(id) {
                stack.push(id.clone());
            }
        });
    }

    fn on_exit(&self, id: &Id, _ctx: LayerContext<'_, S>) {
        SPAN_STACK.with(|stack| {
            let mut stack = stack.borrow_mut();
            if stack.last() == Some(id) {
                stack.pop();
            }
        });
    }

    fn on_close(&self, id: Id, _ctx: LayerContext<'_, S>) {
        if let Some(entry) = registry_entry(&id) {
            let mut guard = match entry.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(mut state) = guard.take()
                && let Some(mut otel_span) = state.otel_span.take()
            {
                use opentelemetry::trace::Span as _;
                otel_span.end();
            }
        }
        if let Ok(mut registry) = SPAN_REGISTRY.lock() {
            registry.remove(&id);
        }
        SPAN_STACK.with(|stack| {
            let mut stack = stack.borrow_mut();
            if stack.last() == Some(&id) {
                stack.pop();
            }
        });
    }

    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        let level = event_metadata_level(event.metadata());
        if level == "silent" {
            return;
        }
        let mut collector = FieldCollector { fields: Map::new() };
        event.record(&mut collector);

        let stack = SPAN_STACK.with(|stack| stack.borrow().clone());
        let scope = snapshot_scope(&stack);
        let correlation_attrs: Vec<(String, Value)> =
            crate::correlation::current_correlation_context().attributes.into_iter().collect();

        let message = collector
            .fields
            .remove("message")
            .map(|value| match value {
                Value::String(s) => s,
                other => other.to_string(),
            })
            .unwrap_or_default();

        let input = LineInput {
            timestamp: crate::otel_helpers::timestamp_now_iso8601(),
            level,
            message,
            service: current_service_log_context(),
            scope,
            correlation_attrs: &correlation_attrs,
            event_fields: collector.fields,
        };
        let line = assemble_line(input);
        println!("{}", safe_json_stringify(&line));

        if OTEL_LOGS_ENABLED.load(Ordering::Acquire) {
            emit_otel_log_record(event.metadata(), &line);
        }
    }
}

fn event_metadata_level(metadata: &Metadata<'_>) -> &'static str {
    match *metadata.level() {
        Level::TRACE => "debug",
        Level::DEBUG => "debug",
        Level::INFO => "info",
        Level::WARN => "warn",
        Level::ERROR => "error",
    }
}

fn value_to_otel(value: &Value) -> opentelemetry::Value {
    match value {
        Value::Bool(b) => opentelemetry::Value::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                opentelemetry::Value::I64(i)
            } else {
                opentelemetry::Value::F64(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => opentelemetry::Value::from(s.clone()),
        other => opentelemetry::Value::from(other.to_string()),
    }
}

fn extract_remote_context(traceparent: &str) -> Context {
    use opentelemetry::propagation::Extractor;
    struct SingleHeader<'a>(&'a str);
    impl Extractor for SingleHeader<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            if key.eq_ignore_ascii_case("traceparent") { Some(self.0) } else { None }
        }
        fn keys(&self) -> Vec<&str> {
            vec!["traceparent"]
        }
    }
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&SingleHeader(traceparent))
    })
}

/// Process-wide OTLP logger provider installed by [`crate::runtime::init`]
/// when the Logs signal has an endpoint. The logs bridge has no global
/// logger-provider slot, so the layer keeps its own SDK handle.
static OTEL_LOG_PROVIDER: LazyLock<Mutex<Option<SdkLoggerProvider>>> =
    LazyLock::new(|| Mutex::new(None));

pub(crate) fn set_otel_log_provider(provider: SdkLoggerProvider) {
    if let Ok(mut guard) = OTEL_LOG_PROVIDER.lock() {
        *guard = Some(provider);
    }
}

pub(crate) fn clear_otel_log_provider() {
    if let Ok(mut guard) = OTEL_LOG_PROVIDER.lock() {
        *guard = None;
    }
}

/// Single site for the OpenTelemetry log-bridge emission so any upstream API
/// drift is a one-function fix. Mirrors the attribute set from logger.ts.
fn emit_otel_log_record(metadata: &Metadata<'_>, line: &Value) {
    use opentelemetry::logs::{AnyValue, LogRecord as _, Logger, LoggerProvider};

    let level = event_metadata_level(metadata);
    if level == "silent" {
        return;
    }
    if !OTEL_LOGS_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let Ok(provider_guard) = OTEL_LOG_PROVIDER.lock() else {
        return;
    };
    let Some(provider) = provider_guard.clone() else {
        return;
    };

    let severity_text = match level {
        "debug" => "DEBUG",
        "info" => "INFO",
        "warn" => "WARN",
        _ => "ERROR",
    };
    let severity = crate::otel_helpers::severity_number_for(match level {
        "debug" => config::LogLevel::Debug,
        "info" => config::LogLevel::Info,
        "warn" => config::LogLevel::Warn,
        _ => config::LogLevel::Error,
    });

    let msg = line.get("msg").and_then(Value::as_str).unwrap_or_default().to_string();
    let now = SystemTime::now();
    let mut attrs: Vec<(opentelemetry::Key, AnyValue)> =
        vec![(opentelemetry::Key::new("log.level"), AnyValue::from(level))];
    if let Some(service) = current_service_log_context() {
        attrs.push((
            opentelemetry::Key::new("service.name"),
            AnyValue::from(service.service_name.clone()),
        ));
        attrs.push((
            opentelemetry::Key::new("service.role"),
            AnyValue::from(service.service_role.clone()),
        ));
    }
    for (line_key, attr_key) in [("request_id", "request.id"), ("correlation_id", "correlation.id")]
    {
        if let Some(id) = line.get(line_key).and_then(Value::as_str) {
            attrs.push((opentelemetry::Key::new(attr_key), AnyValue::from(id.to_string())));
        }
    }
    for (key, attr_key) in [
        ("trace_id", "trace_id"),
        ("span_id", "span_id"),
        ("error_name", "exception.type"),
        ("error_message", "exception.message"),
    ] {
        if let Some(found) = line.get(key).and_then(Value::as_str) {
            attrs.push((opentelemetry::Key::new(attr_key), AnyValue::from(found.to_string())));
        }
    }
    let error = line.get("meta").and_then(error_for_meta);
    let sanitized_meta = line.get("meta").cloned();
    for (key, attr) in attributes_for_sanitized_meta(sanitized_meta.as_ref(), error.as_ref()) {
        let value = match attr {
            crate::log_format::MetaAttr::Str(s) => AnyValue::from(s.clone()),
            crate::log_format::MetaAttr::Num(n) => AnyValue::from(n),
            crate::log_format::MetaAttr::Int(i) => AnyValue::from(i),
            crate::log_format::MetaAttr::Bool(b) => AnyValue::from(b),
        };
        attrs.push((opentelemetry::Key::new(key), value));
    }

    let logger = provider.logger(crate::constants::INSTRUMENTATION_NAME);
    let mut record = logger.create_log_record();
    record.set_body(AnyValue::from(msg));
    record.set_severity_number(severity);
    record.set_severity_text(severity_text);
    record.set_timestamp(now);
    record.set_observed_timestamp(now);
    if let Some(span_context) = current_otel_span_context()
        && span_context.is_valid()
    {
        record.set_trace_context(
            span_context.trace_id(),
            span_context.span_id(),
            Some(span_context.trace_flags()),
        );
    }
    record.add_attributes(attrs);
    logger.emit(record);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ScalarAttributes;
    use std::collections::HashMap;

    fn scope(
        request_id: Option<&str>,
        correlation_id: Option<&str>,
        trace_id: Option<&str>,
        span_id: Option<&str>,
    ) -> ScopeSnapshot {
        ScopeSnapshot {
            request_id: request_id.map(str::to_string),
            correlation_id: correlation_id.map(str::to_string),
            trace_id: trace_id.map(str::to_string),
            span_id: span_id.map(str::to_string),
            span_context: None,
        }
    }

    #[test]
    fn mirrors_ts_console_line_shape() {
        let service =
            ServiceLogContext { service_name: "hoot-api".into(), service_role: "api".into() };
        let mut fields = Map::new();
        fields.insert("method".into(), Value::String("GET".into()));
        fields.insert("durationMs".into(), Value::from(12));
        let line = assemble_line(LineInput {
            timestamp: "2026-08-25T10:00:00.000Z".into(),
            level: "info",
            message: "request completed".into(),
            service: Some(&service),
            scope: scope(Some("req-1"), Some("corr-1"), Some("trace-1"), Some("span-1")),
            correlation_attrs: &[],
            event_fields: fields,
        });
        assert_eq!(
            line,
            serde_json::json!({
                "t": "2026-08-25T10:00:00.000Z",
                "level": "info",
                "msg": "request completed",
                "service_name": "hoot-api",
                "service_role": "api",
                "request_id": "req-1",
                "correlation_id": "corr-1",
                "trace_id": "trace-1",
                "span_id": "span-1",
                "meta": {"method": "GET", "durationMs": 12}
            })
        );
    }

    #[test]
    fn hoists_error_fields_above_meta() {
        let mut fields = Map::new();
        fields.insert("error_name".into(), Value::String("RegistryError".into()));
        fields.insert("error_message".into(), Value::String("not found".into()));
        let line = assemble_line(LineInput {
            timestamp: "t".into(),
            level: "error",
            message: "failed".into(),
            service: None,
            scope: scope(None, None, None, None),
            correlation_attrs: &[],
            event_fields: fields,
        });
        assert_eq!(line["error_name"], serde_json::json!("RegistryError"));
        assert_eq!(line["error_message"], serde_json::json!("not found"));
        assert!(line.get("meta").is_none());
    }

    #[test]
    fn spreads_correlation_attributes_and_sanitizes_meta() {
        let attrs: ScalarAttributes =
            HashMap::from([("queue".to_string(), Value::String("email.send".to_string()))]);
        let owned: Vec<(String, Value)> = attrs.into_iter().collect();
        let mut fields = Map::new();
        fields.insert("password".into(), Value::String("hunter2".into()));
        let line = assemble_line(LineInput {
            timestamp: "t".into(),
            level: "debug",
            message: "job started".into(),
            service: None,
            scope: scope(None, None, None, None),
            correlation_attrs: &owned,
            event_fields: fields,
        });
        assert_eq!(line["queue"], serde_json::json!("email.send"));
        assert_eq!(line["meta"]["password"], serde_json::json!("[redacted]"));
    }
}
