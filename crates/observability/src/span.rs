//! Span helpers — port of `packages/observability/src/span.ts`, expressed in
//! tracing terms: spans are created through `tracing` macros and bridged to
//! OpenTelemetry by [`crate::layer::ObservabilityLayer`].

use serde_json::Value;
use std::future::Future;
use tracing::Instrument;
use tracing::Span;

/// Record a value onto a span field, mapping JSON scalars to tracing's
/// primitive field types and stringifying everything else.
pub(crate) fn record_value(span: &Span, key: &'static str, value: &Value) {
    match value {
        Value::String(s) => {
            span.record(key, s.as_str());
        }
        Value::Bool(b) => {
            span.record(key, *b);
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                span.record(key, i);
            } else if let Some(f) = n.as_f64() {
                span.record(key, f);
            }
        }
        other => {
            let rendered = other.to_string();
            span.record(key, rendered.as_str());
        }
    }
}

/// Run `f` inside a child span with the given name (`withSpan`). Attributes
/// become span fields; the layer mirrors them onto the OpenTelemetry twin.
pub fn with_span<T>(
    name: &'static str,
    otel_span_name: String,
    attributes: impl IntoIterator<Item = (&'static str, Value)>,
    f: impl FnOnce(&Span) -> T,
) -> T {
    // tracing's span! macro requires a const span name (it is baked into a
    // static Metadata); the dynamic name rides in the `otel.span_name` field,
    // which the layer uses for the OpenTelemetry twin.
    let otel_span_name = if otel_span_name.is_empty() { name.to_string() } else { otel_span_name };
    let span = tracing::info_span!(
        "with_span",
        otel.span_kind = "internal",
        otel.span_name = %otel_span_name,
    );
    for (key, value) in attributes {
        record_value(&span, key, &value);
    }
    let _guard = span.enter();
    f(&span)
}

/// Async variant keeping the span entered across await points.
pub async fn with_span_async<T, F>(name: &'static str, otel_span_name: String, f: F) -> T
where
    F: Future<Output = T>,
{
    let otel_span_name = if otel_span_name.is_empty() { name.to_string() } else { otel_span_name };
    let span = tracing::info_span!("with_span_async", otel.span_kind = "internal", otel.span_name = %otel_span_name);
    f.instrument(span).await
}

/// Set attributes on the currently active span
/// (`setActiveSpanAttributes`); safe no-op without an active span.
pub fn set_active_span_attributes(attributes: impl IntoIterator<Item = (&'static str, Value)>) {
    let span = Span::current();
    for (key, value) in attributes {
        record_value(&span, key, &value);
    }
}

/// Emit a structured event attached to the current span context
/// (`addSpanEvent` equivalent; safe no-op outside spans).
pub fn add_span_event(name: &str, attributes: &[(&'static str, Value)]) {
    tracing::debug!(target: "observability::span_event", event_name = %name);
    set_active_span_attributes(attributes.iter().map(|(k, v)| (*k, v.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_span_returns_value_without_subscriber() {
        // Helpers must be safe no-ops when no subscriber is installed.
        let result = with_span(
            "unit.success",
            "unit.success".to_string(),
            [("test.k", Value::from(1i64))],
            |_span| 42,
        );
        assert_eq!(result, 42);
    }

    #[test]
    fn active_span_helpers_are_safe_without_spans() {
        set_active_span_attributes([("y", Value::Bool(true))]);
        add_span_event("orphan.event", &[("x", Value::from(2i64))]);
    }

    #[tokio::test]
    async fn with_span_async_resolves() {
        let value = with_span_async("unit.async", "unit.async".to_string(), async { "ok" }).await;
        assert_eq!(value, "ok");
    }
}
