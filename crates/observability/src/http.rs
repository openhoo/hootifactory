//! HTTP request instrumentation — port of `packages/observability/src/http.ts`
//! as a tower Layer. Creates a SERVER span with trusted
//! `x-request-id`/`x-correlation-id` passthrough (regex-validated), records
//! status/route, and emits `http.server.*` metrics through the OpenTelemetry
//! meter provider (no-ops when OTEL is disabled).

use std::future::Future;
use std::task::{Context as TaskContext, Poll};

use http::{HeaderMap, Request, Response};
use tower::Layer;
use tracing::Instrument;

use crate::constants::{
    ATTR_HTTP_REQUEST_METHOD, ATTR_HTTP_RESPONSE_STATUS_CODE, HEADER_CORRELATION_ID,
    HEADER_REQUEST_ID,
};
use crate::correlation::{
    CorrelationContext, current_correlation_context, trusted_inbound_id,
    with_correlation_context_async,
};
use crate::metrics::instruments;
use crate::otel_helpers::{base_http_attributes, default_http_route, now};

/// Extension inserted by handlers to refine the route AFTER the middleware's
/// initial coarse grouping (`telemetry.setRoute`).
#[derive(Debug, Clone)]
pub struct RouteHint(pub String);

/// Extension carrying resolved per-request telemetry ids for handlers.
#[derive(Debug, Clone)]
pub struct HttpTelemetry {
    pub request_id: String,
    pub correlation_id: String,
}

struct RequestTelemetryContext {
    method: String,
    path: String,
    route: String,
    scheme: String,
    host: String,
    request_id: String,
    correlation_id: String,
}

fn request_telemetry(request: &Request<axum::body::Body>) -> RequestTelemetryContext {
    let method = request.method().as_str().to_ascii_uppercase();
    let path = request.uri().path().to_owned();
    let route = default_http_route(&path);
    let scheme = request.uri().scheme_str().unwrap_or("http").to_owned();
    let host = request
        .uri()
        .host()
        .map(str::to_owned)
        .or_else(|| {
            header_value(request.headers(), http::header::HOST.as_str())
                .map(|value| value.split(':').next().unwrap_or(value).to_owned())
        })
        .unwrap_or_default();
    let inbound_request_id = header_value(request.headers(), HEADER_REQUEST_ID)
        .and_then(|value| trusted_inbound_id(Some(value)));
    let inbound_correlation_id = header_value(request.headers(), HEADER_CORRELATION_ID)
        .and_then(|value| trusted_inbound_id(Some(value)));
    let request_id =
        inbound_request_id.map_or_else(|| uuid::Uuid::new_v4().to_string(), ToString::to_string);
    let correlation_id = inbound_correlation_id.or(inbound_request_id).map_or_else(
        || current_correlation_context().correlation_id.unwrap_or_else(|| request_id.clone()),
        ToString::to_string,
    );
    RequestTelemetryContext { method, path, route, scheme, host, request_id, correlation_id }
}

fn request_span(telemetry: &RequestTelemetryContext) -> tracing::Span {
    let span_name = format!("{} {}", telemetry.method, telemetry.route);
    let span = tracing::info_span!(
        "http_request",
        otel.span_kind = "server",
        otel.span_name = %span_name,
        request_id = %telemetry.request_id,
        correlation_id = %telemetry.correlation_id,
        "http.request.method" = %telemetry.method,
        "url.scheme" = %telemetry.scheme,
        "server.address" = %telemetry.host,
        "url.path" = %telemetry.path,
        "http.route" = %telemetry.route,
        "http.response.status_code" = tracing::field::Empty,
    );
    for (key, value) in base_http_attributes(
        &telemetry.method,
        &telemetry.scheme,
        &telemetry.host,
        &telemetry.path,
        &telemetry.route,
    ) {
        span.record(key, value.as_str());
    }
    span
}

fn record_http_result<Body, Error>(
    result: &Result<Response<Body>, Error>,
    span: &tracing::Span,
    method: &str,
    route: &str,
    duration_seconds: f64,
) {
    let (status, final_route) = match result {
        Ok(response) => {
            let status = response.status().as_u16();
            let route = response
                .extensions()
                .get::<RouteHint>()
                .map(|hint| hint.0.clone())
                .unwrap_or_else(|| route.to_owned());
            span.record("http.response.status_code", i64::from(status));
            if let Some(span_id) = span.id() {
                crate::layer::note_http_response(&span_id, status, &route);
            }
            (status, route)
        }
        Err(_) => (500, route.to_owned()),
    };
    let attrs = vec![
        opentelemetry::KeyValue::new(ATTR_HTTP_REQUEST_METHOD, method.to_owned()),
        opentelemetry::KeyValue::new(ATTR_HTTP_RESPONSE_STATUS_CODE, i64::from(status)),
        opentelemetry::KeyValue::new("http.route", final_route),
    ];
    instruments().http_requests.add(1, &attrs);
    instruments().http_request_duration.record(duration_seconds, &attrs);
}

#[derive(Debug, Clone, Default)]
pub struct InstrumentLayer;

impl<S> Layer<S> for InstrumentLayer {
    type Service = InstrumentService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        InstrumentService { inner }
    }
}

#[derive(Debug, Clone)]
pub struct InstrumentService<S> {
    inner: S,
}

impl<S, ResBody> tower::Service<Request<axum::body::Body>> for InstrumentService<S>
where
    S: tower::Service<Request<axum::body::Body>, Response = Response<ResBody>>
        + Send
        + 'static
        + Clone,
    S::Future: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future =
        std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<axum::body::Body>) -> Self::Future {
        let mut this = self.clone();
        Box::pin(async move {
            let telemetry = request_telemetry(&request);
            let correlation = CorrelationContext {
                request_id: Some(telemetry.request_id.clone()),
                correlation_id: Some(telemetry.correlation_id.clone()),
                ..CorrelationContext::default()
            };
            let span = request_span(&telemetry);
            let base_metric_attrs = vec![
                opentelemetry::KeyValue::new(ATTR_HTTP_REQUEST_METHOD, telemetry.method.clone()),
                opentelemetry::KeyValue::new("http.route", telemetry.route.clone()),
            ];
            instruments().http_active_requests.add(1, &base_metric_attrs);
            let started = now();

            request.extensions_mut().insert(HttpTelemetry {
                request_id: telemetry.request_id.clone(),
                correlation_id: telemetry.correlation_id.clone(),
            });

            let future = this.inner.call(request);
            let response_span = span.clone();
            let instrumented = async move {
                let span = response_span;
                let result = future.await;
                let duration_seconds = started.0.elapsed().as_secs_f64();
                instruments().http_active_requests.add(-1, &base_metric_attrs);
                record_http_result(
                    &result,
                    &span,
                    &telemetry.method,
                    &telemetry.route,
                    duration_seconds,
                );
                result
            };

            with_correlation_context_async(correlation, instrumented.instrument(span)).await
        })
    }
}

fn header_value<'a>(headers: &'a HeaderMap, name: &'static str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Exact semantics of `^[A-Za-z0-9._-]{1,128}$` without a regex engine.
pub(crate) fn is_trusted_correlation_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
