//! OpenTelemetry helper coercion + endpoint resolution — port of
//! `packages/observability/src/otel-helpers.ts`.

use std::time::Instant;

use chrono::Utc;

use crate::constants::{
    ATTR_HTTP_REQUEST_METHOD, ATTR_SERVER_ADDRESS, ATTR_URL_PATH, ATTR_URL_SCHEME,
    INSTRUMENTATION_NAME,
};
use crate::types::{OtelSettings, Signal};

/// Resolve the OTLP endpoint for a signal: per-signal override wins, else the
/// shared endpoint with `/v1/<signal>` appended (`endpointFor`).
pub fn endpoint_for(settings: &OtelSettings, signal: Signal) -> Option<String> {
    let specific = match signal {
        Signal::Traces => &settings.trace_endpoint,
        Signal::Metrics => &settings.metric_endpoint,
        Signal::Logs => &settings.log_endpoint,
    };
    if let Some(specific) = specific {
        return Some(specific.clone());
    }
    settings.shared_endpoint.clone().map(|base| format!("{base}{}", signal.v1_path()))
}

/// Parse `key=value` comma-separated lists (OTLP headers / resource attrs).
pub fn parse_key_value_list(value: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in value.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let Some(separator) = item.find('=') else {
            continue;
        };
        if separator == 0 {
            continue;
        }
        let key = item[..separator].trim();
        if key.is_empty() {
            continue;
        }
        out.push((key.to_string(), item[separator + 1..].trim().to_string()));
    }
    out
}

/// Coarse route grouping for span names and low-cardinality metrics
/// (`defaultHttpRoute`). Exact parity with the TS implementation.
pub fn default_http_route(pathname: &str) -> String {
    if pathname == "/healthz" || pathname == "/readyz" || pathname == "/token" {
        return pathname.to_string();
    }
    if pathname.starts_with("/api/auth") {
        return "/api/auth/*".to_string();
    }
    if pathname.starts_with("/api/") {
        return "/api/*".to_string();
    }
    // pathname.split("/", 4) in TS yields at most 4 elements; index 3 exists
    // only when there are three non-empty leading segments after "/".
    let mut parts = pathname.split('/');
    let _empty = parts.next();
    let mount = parts.next().unwrap_or("");
    let org = parts.next().unwrap_or("");
    let repo = parts.next().unwrap_or("");
    if !mount.is_empty() && !org.is_empty() && !repo.is_empty() {
        return format!("/{mount}/*");
    }
    if !mount.is_empty() {
        return if pathname == format!("/{mount}") {
            format!("/{mount}")
        } else {
            format!("/{mount}/*")
        };
    }
    if pathname == "/" { "/".to_string() } else { "/*".to_string() }
}

/// Base server-span attributes (`baseHttpAttributes`).
pub fn base_http_attributes(
    method: &str,
    scheme: &str,
    host: &str,
    path: &str,
    route: &str,
) -> Vec<(&'static str, String)> {
    vec![
        (ATTR_HTTP_REQUEST_METHOD, method.to_string()),
        (ATTR_URL_SCHEME, scheme.trim_end_matches(':').to_string()),
        (ATTR_SERVER_ADDRESS, host.to_string()),
        (ATTR_URL_PATH, path.to_string()),
        ("http.route", route.to_string()),
    ]
}
/// RFC3339 UTC timestamp with millisecond precision and trailing `Z`
/// (parity with JS `Date#toISOString`).
pub fn timestamp_now_iso8601() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

#[derive(Debug, Clone, Copy)]
pub struct Started(pub Instant);

pub fn now() -> Started {
    Started(Instant::now())
}

pub fn elapsed_ms(started: Started) -> f64 {
    let millis = started.0.elapsed().as_secs_f64() * 1000.0;
    (millis * 100.0).round() / 100.0
}

pub fn severity_number_for(level: config::LogLevel) -> opentelemetry::logs::Severity {
    match level {
        config::LogLevel::Debug => opentelemetry::logs::Severity::Debug,
        config::LogLevel::Info => opentelemetry::logs::Severity::Info,
        config::LogLevel::Warn => opentelemetry::logs::Severity::Warn,
        config::LogLevel::Error => opentelemetry::logs::Severity::Error,
        config::LogLevel::Silent => opentelemetry::logs::Severity::Trace,
    }
}
pub fn status_code_for_error(err: &serde_json::Value) -> u16 {
    err.get("status")
        .and_then(serde_json::Value::as_i64)
        .filter(|status| (100..=599).contains(status))
        .map(|status| status as u16)
        .unwrap_or(500)
}

pub(crate) fn tracer() -> opentelemetry::global::BoxedTracer {
    let version = crate::runtime::service_version();
    opentelemetry::global::tracer_with_scope(
        opentelemetry::InstrumentationScope::builder(INSTRUMENTATION_NAME)
            .with_version(version)
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(
        shared: Option<&str>,
        traces: Option<&str>,
        metrics: Option<&str>,
        logs: Option<&str>,
    ) -> OtelSettings {
        OtelSettings {
            sdk_disabled: false,
            service_name: "svc".into(),
            service_version: "0.0.0".into(),
            resource_attributes: vec![],
            deployment_environment: "development".into(),
            service_role: "api".into(),
            instance_id: "inst".into(),
            headers: vec![],
            trace_endpoint: traces.map(str::to_string),
            metric_endpoint: metrics.map(str::to_string),
            log_endpoint: logs.map(str::to_string),
            shared_endpoint: shared.map(str::to_string),
            metric_export_interval_ms: 60_000,
        }
    }

    #[test]
    fn endpoint_prefers_signal_specific_override() {
        let s = settings(Some("http://collector:4318"), Some("http://t/v1/traces"), None, None);
        assert_eq!(endpoint_for(&s, Signal::Traces).as_deref(), Some("http://t/v1/traces"));
        assert_eq!(
            endpoint_for(&s, Signal::Metrics).as_deref(),
            Some("http://collector:4318/v1/metrics")
        );
        assert_eq!(
            endpoint_for(&s, Signal::Logs).as_deref(),
            Some("http://collector:4318/v1/logs")
        );
    }

    #[test]
    fn endpoint_absent_without_configuration() {
        let s = settings(None, None, None, None);
        assert!(endpoint_for(&s, Signal::Traces).is_none());
        let s = settings(Some("http://collector:4318"), None, None, None);
        assert_eq!(
            endpoint_for(&s, Signal::Traces).as_deref(),
            Some("http://collector:4318/v1/traces")
        );
    }

    #[test]
    fn parses_comma_separated_pairs_and_trims() {
        assert_eq!(
            parse_key_value_list(" a = 1 , b=two "),
            vec![("a".to_string(), "1".to_string()), ("b".to_string(), "two".to_string())]
        );
        assert_eq!(parse_key_value_list("k=a=b"), vec![("k".to_string(), "a=b".to_string())]);
        assert_eq!(
            parse_key_value_list("=novalue, ,valid=ok,=skip"),
            vec![("valid".to_string(), "ok".to_string())]
        );
        assert!(parse_key_value_list("").is_empty());
    }

    #[test]
    fn groups_routes_like_ts() {
        assert_eq!(default_http_route("/healthz"), "/healthz");
        assert_eq!(default_http_route("/readyz"), "/readyz");
        assert_eq!(default_http_route("/token"), "/token");
        assert_eq!(default_http_route("/api/auth/login"), "/api/auth/*");
        assert_eq!(default_http_route("/api/v1/orgs"), "/api/*");
        assert_eq!(default_http_route("/npm/acme/left-pad"), "/npm/*");
        assert_eq!(default_http_route("/npm"), "/npm");
        assert_eq!(default_http_route("/npm/"), "/npm/*");
        assert_eq!(default_http_route("/"), "/");
        assert_eq!(default_http_route("/favicon.ico"), "/favicon.ico");
    }

    #[test]
    fn derives_status_codes_from_error_shapes() {
        assert_eq!(status_code_for_error(&serde_json::json!({"status": 404})), 404);
        assert_eq!(status_code_for_error(&serde_json::json!({"status": 599, "extra": true})), 599);
        assert_eq!(status_code_for_error(&serde_json::json!({"status": 99})), 500);
        assert_eq!(status_code_for_error(&serde_json::json!({"status": 600})), 500);
        assert_eq!(status_code_for_error(&serde_json::json!({"status": "404"})), 500);
        assert_eq!(status_code_for_error(&serde_json::Value::Null), 500);
    }

    #[test]
    fn base_attributes_match_conventions() {
        let attrs = base_http_attributes(
            "GET",
            "https:",
            "registry.example",
            "/v2/a/b/manifests/x",
            "/v2/*",
        );
        assert_eq!(
            attrs,
            vec![
                ("http.request.method", "GET".to_string()),
                ("url.scheme", "https".to_string()),
                ("server.address", "registry.example".to_string()),
                ("url.path", "/v2/a/b/manifests/x".to_string()),
                ("http.route", "/v2/*".to_string()),
            ]
        );
    }

    #[test]
    fn elapsed_measures_millis_with_two_decimals() {
        let started = now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let ms = elapsed_ms(started);
        assert!(ms >= 4.9, "{ms}");
        assert!(ms < 500.0, "{ms}");
    }
}
