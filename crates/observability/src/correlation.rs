//! Correlation context propagation — port of `packages/observability/src/correlation.ts`.
//!
//! TS uses `AsyncLocalStorage`; here a tokio task-local carries the
//! [`CorrelationContext`] across await points, and the tracing layer picks the
//! ids up when rendering log lines.

use std::collections::HashMap;
use std::future::Future;

use serde_json::Value;

use tokio::task_local;

use crate::constants::HEADER_TRACEPARENT;
use crate::types::{LogAttributeValue, ScalarAttributes, TelemetryContextCarrier};
task_local! {
    static CORRELATION: CorrelationContext;
    static REMOTE_PARENT: std::cell::RefCell<Option<String>>;
}

/// Per-task correlation state (`CorrelationContext` in types.ts).
#[derive(Debug, Clone, Default)]
pub struct CorrelationContext {
    pub request_id: Option<String>,
    pub correlation_id: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub attributes: ScalarAttributes,
}

/// Trust an inbound id only when it matches `^[A-Za-z0-9._-]{1,128}$`
/// (`trustedInboundCorrelationId`). Delegates to the shared validator in
/// [`crate::http`].
pub fn trusted_inbound_id(value: Option<&str>) -> Option<&str> {
    let value = value?;
    if crate::http::is_trusted_correlation_id(value) { Some(value) } else { None }
}

impl CorrelationContext {
    fn merge(parent: &CorrelationContext, next: CorrelationContext) -> CorrelationContext {
        let mut merged = parent.clone();
        if next.request_id.is_some() {
            merged.request_id = next.request_id;
        }
        if next.correlation_id.is_some() {
            merged.correlation_id = next.correlation_id;
        }
        if next.trace_id.is_some() {
            merged.trace_id = next.trace_id;
        }
        if next.span_id.is_some() {
            merged.span_id = next.span_id;
        }
        for (key, value) in next.attributes {
            merged.attributes.insert(key, value);
        }
        merged
    }
}

fn empty_context() -> CorrelationContext {
    CorrelationContext::default()
}

/// Current correlation context, merging any ambient task-local store.
pub fn current_correlation_context() -> CorrelationContext {
    CORRELATION.try_with(|ctx| ctx.clone()).unwrap_or_else(|_| empty_context())
}

/// Run `f` with `next` layered onto the ambient context (parent fields win
/// unless overridden by `next`; attributes merge per-key).
pub fn with_correlation_context<T>(next: CorrelationContext, f: impl FnOnce() -> T) -> T {
    let parent = current_correlation_context();
    let merged = CorrelationContext::merge(&parent, next);
    CORRELATION.sync_scope(merged, f)
}

/// Async variant keeping the context alive across await points.
pub async fn with_correlation_context_async<T, F>(next: CorrelationContext, f: F) -> T
where
    F: Future<Output = T>,
{
    let parent = current_correlation_context();
    let merged = CorrelationContext::merge(&parent, next);
    CORRELATION.scope(merged, f).await
}

/// Layer extra scalar log attributes onto the ambient context.
pub fn with_log_attributes<T>(attributes: ScalarAttributes, f: impl FnOnce() -> T) -> T {
    let ctx = CorrelationContext { attributes, ..CorrelationContext::default() };
    with_correlation_context(ctx, f)
}

/// Capture the current correlation ids plus W3C trace headers for the active
/// OpenTelemetry span so queue producers can hand context to consumers.
pub fn capture_telemetry_context() -> TelemetryContextCarrier {
    let mut carrier_map: HashMap<String, String> = HashMap::new();
    if let Some(span_context) = crate::layer::current_otel_span_context() {
        // Wire format identical to TraceContextPropagator::inject_context.
        if span_context.is_valid() {
            carrier_map.insert(
                HEADER_TRACEPARENT.to_string(),
                format!(
                    "{:02x}-{}-{}-{:02x}",
                    0u8,
                    span_context.trace_id(),
                    span_context.span_id(),
                    span_context.trace_flags().to_u8()
                ),
            );
            let trace_state = span_context.trace_state().header();
            if !trace_state.is_empty() {
                carrier_map.insert("tracestate".to_string(), trace_state);
            }
        }
    }
    let current = current_correlation_context();
    TelemetryContextCarrier {
        trace: if carrier_map.is_empty() { None } else { Some(carrier_map) },
        request_id: current.request_id,
        correlation_id: current.correlation_id,
    }
}

/// Restore a captured carrier: its traceparent becomes the remote parent of
/// the first root span created inside, and its request/correlation ids join
/// the correlation store. With no carrier `f` runs unchanged.
pub async fn with_telemetry_context<T, F>(carrier: Option<TelemetryContextCarrier>, f: F) -> T
where
    F: Future<Output = T>,
{
    let Some(carrier) = carrier else {
        return f.await;
    };
    let traceparent = carrier.trace.as_ref().and_then(|headers| {
        headers
            .get(HEADER_TRACEPARENT)
            .or_else(|| headers.get("traceparent".to_uppercase().as_str()))
            .cloned()
    });
    let correlation = CorrelationContext {
        request_id: carrier.request_id.clone(),
        // Fall back to the requestId when the carrier has no correlationId.
        correlation_id: carrier.correlation_id.or(carrier.request_id),
        ..CorrelationContext::default()
    };
    let inner = with_correlation_context_async(correlation, f);
    REMOTE_PARENT.scope(std::cell::RefCell::new(traceparent), inner).await
}

/// Raw remote-parent marker consumed by the tracing layer for the first root
/// span created inside the current task.
pub(crate) fn take_current_remote_parent() -> Option<String> {
    REMOTE_PARENT.try_with(|slot| slot.borrow_mut().take()).ok().flatten()
}

/// Filter OTel-style attributes down to scalars (`scalarLogAttributes`).
pub fn scalar_log_attributes(
    attributes: impl IntoIterator<Item = (String, Value)>,
) -> ScalarAttributes {
    attributes
        .into_iter()
        .filter(|(_, value)| matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_)))
        .collect::<HashMap<String, LogAttributeValue>>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_regex_accepts_safe_ids() {
        assert_eq!(trusted_inbound_id(Some("abc123")), Some("abc123"));
        assert_eq!(
            trusted_inbound_id(Some("req.with-dots_and_underscores")),
            Some("req.with-dots_and_underscores")
        );
        assert_eq!(trusted_inbound_id(Some("a")), Some("a"));
        let max_len = "a".repeat(128);
        assert_eq!(trusted_inbound_id(Some(max_len.as_str())), Some(max_len.as_str()));
    }

    #[test]
    fn trust_regex_rejects_unsafe_ids() {
        assert!(trusted_inbound_id(None).is_none());
        assert!(trusted_inbound_id(Some("")).is_none());
        assert!(trusted_inbound_id(Some("with space")).is_none());
        assert!(trusted_inbound_id(Some("slash/injected")).is_none());
        assert!(trusted_inbound_id(Some("newline\ninjected")).is_none());
        assert!(trusted_inbound_id(Some("unicode-\u{1F989}")).is_none());
        let too_long = "a".repeat(129);
        assert!(trusted_inbound_id(Some(too_long.as_str())).is_none());
    }

    #[test]
    fn merges_parent_and_child_fields_and_attributes() {
        with_correlation_context(
            CorrelationContext {
                request_id: Some("req-1".into()),
                attributes: scalar_log_attributes([("a".to_string(), serde_json::json!(1))]),
                ..CorrelationContext::default()
            },
            || {
                with_correlation_context(
                    CorrelationContext {
                        correlation_id: Some("corr-1".into()),
                        attributes: scalar_log_attributes([(
                            "b".to_string(),
                            serde_json::json!(2),
                        )]),
                        ..CorrelationContext::default()
                    },
                    || {
                        let ctx = current_correlation_context();
                        assert_eq!(ctx.request_id.as_deref(), Some("req-1"));
                        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-1"));
                        assert_eq!(ctx.attributes.get("a"), Some(&serde_json::json!(1)));
                        assert_eq!(ctx.attributes.get("b"), Some(&serde_json::json!(2)));
                    },
                );
            },
        );
    }

    #[test]
    fn with_log_attributes_layers_onto_existing_context() {
        with_correlation_context(
            CorrelationContext {
                request_id: Some("req-attr".into()),
                attributes: scalar_log_attributes([("base".to_string(), serde_json::json!(1))]),
                ..CorrelationContext::default()
            },
            || {
                with_log_attributes(
                    scalar_log_attributes([("scoped".to_string(), serde_json::json!(2))]),
                    || {
                        let ctx = current_correlation_context();
                        assert_eq!(ctx.request_id.as_deref(), Some("req-attr"));
                        assert_eq!(ctx.attributes.get("base"), Some(&serde_json::json!(1)));
                        assert_eq!(ctx.attributes.get("scoped"), Some(&serde_json::json!(2)));
                    },
                );
            },
        );
    }

    #[test]
    fn capture_carries_ids_without_trace_headers_outside_spans() {
        with_correlation_context(
            CorrelationContext {
                request_id: Some("req-cap".into()),
                correlation_id: Some("corr-cap".into()),
                ..CorrelationContext::default()
            },
            || {
                let carrier = capture_telemetry_context();
                assert_eq!(carrier.request_id.as_deref(), Some("req-cap"));
                assert_eq!(carrier.correlation_id.as_deref(), Some("corr-cap"));
                assert!(carrier.trace.is_none());
            },
        );
    }

    #[tokio::test]
    async fn telemetry_context_round_trips_request_and_correlation_ids() {
        let carrier = with_correlation_context(
            CorrelationContext {
                request_id: Some("req-rt".into()),
                correlation_id: Some("corr-rt".into()),
                ..CorrelationContext::default()
            },
            capture_telemetry_context,
        );

        with_telemetry_context(Some(carrier), async {
            let ctx = current_correlation_context();
            assert_eq!(ctx.request_id.as_deref(), Some("req-rt"));
            assert_eq!(ctx.correlation_id.as_deref(), Some("corr-rt"));
        })
        .await;
    }

    #[tokio::test]
    async fn telemetry_context_falls_back_to_request_id_for_correlation() {
        with_telemetry_context(
            Some(TelemetryContextCarrier {
                request_id: Some("req-2".into()),
                ..TelemetryContextCarrier::default()
            }),
            async {
                assert_eq!(current_correlation_context().correlation_id.as_deref(), Some("req-2"));
            },
        )
        .await;
    }

    #[tokio::test]
    async fn no_carrier_runs_fn_in_current_context() {
        with_telemetry_context(None, async {
            assert!(current_correlation_context().request_id.is_none());
        })
        .await;
    }

    #[test]
    fn scalar_filter_keeps_only_scalars() {
        let attrs = scalar_log_attributes([
            ("s".to_string(), serde_json::json!("x")),
            ("n".to_string(), serde_json::json!(1)),
            ("b".to_string(), serde_json::json!(true)),
            ("arr".to_string(), serde_json::json!([1, 2])),
            ("nested".to_string(), serde_json::json!({"y": 1})),
        ]);
        assert_eq!(attrs.len(), 3);
        assert!(attrs.contains_key("s") && attrs.contains_key("n") && attrs.contains_key("b"));
    }
}
