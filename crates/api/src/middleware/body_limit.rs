//! Request body limits. Port of `enforceRequestBodyLimits` in
//! `apps/api/src/middleware/request-safety.ts`: the `Content-Length` header is
//! validated up front (invalid ⇒ 400, over-budget ⇒ 413) with the envelope
//! keyed to the surface — registry-protocol paths get the OCI-style registry
//! error, everything else the generic API JSON error. Every body is also
//! wrapped in `http_body_util::Limited`, including handlers that consume
//! `Request` or `Body` directly and bypass Axum's extractor-only body limit.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hooti_core::{Errors, RegistryError, RegistryErrorCode};
use http_body_util::Limited;
use registry::RegistryPluginRegistry;

use crate::error_response::ApiError;
use crate::state::AppState;

/// Outcome of the pure content-length gate (`BodyLimitVerdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimitVerdict {
    Allow,
    /// Invalid `Content-Length` header value.
    InvalidLength,
    /// Declared body exceeds the configured ceiling.
    TooLarge,
}

/// Marker error for a present-but-invalid `Content-Length` header value
/// (non-digit or empty after trimming).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidContentLength;

/// Parse a raw `Content-Length` header (`parseContentLength`): digits only.
/// The safe-integer bound comes free on 64-bit targets where `u64` parses
/// exactly like JS numbers for realistic header values.
pub fn parse_content_length(value: Option<&str>) -> Result<Option<u64>, InvalidContentLength> {
    let Some(value) = value else { return Ok(None) };
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidContentLength);
    }
    trimmed.parse::<u64>().map(Some).map_err(|_| InvalidContentLength)
}

/// The pure decision for the declared content length against the upload budget.
#[must_use]
pub fn body_limit_verdict(max_upload_bytes: u64, content_length: Option<&str>) -> BodyLimitVerdict {
    match parse_content_length(content_length) {
        Err(InvalidContentLength) => BodyLimitVerdict::InvalidLength,
        Ok(None) => BodyLimitVerdict::Allow,
        Ok(Some(len)) if len > max_upload_bytes => BodyLimitVerdict::TooLarge,
        Ok(Some(_)) => BodyLimitVerdict::Allow,
    }
}

/// Whether a path is served by an explicit app route (never a registry mount):
/// `/api*`, health endpoints, and module-owned app-level routes.
#[must_use]
pub fn is_explicit_app_path(path: &str, registry: &RegistryPluginRegistry) -> bool {
    if path == "/api" || path.starts_with("/api/") || path == "/healthz" || path == "/readyz" {
        return true;
    }
    crate::registry_dispatch::is_registry_app_path(path, registry)
}

fn limit_request_body(
    request: axum::http::Request<axum::body::Body>,
    limit: usize,
) -> axum::http::Request<axum::body::Body> {
    let (parts, body) = request.into_parts();
    let limited = axum::body::Body::new(Limited::new(body, limit));
    axum::http::Request::from_parts(parts, limited)
}

/// The axum layer body (`enforceRequestBodyLimits`).
pub async fn enforce_body_limits(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    let path = request.uri().path().to_owned();
    let content_length = request.headers().get("content-length").and_then(|v| v.to_str().ok());
    let verdict = body_limit_verdict(state.env.registry.max_upload_bytes, content_length);
    if verdict == BodyLimitVerdict::Allow {
        let limit = usize::try_from(state.env.registry.max_upload_bytes).unwrap_or(usize::MAX);
        return Ok(next.run(limit_request_body(request, limit)).await);
    }
    // Registry-protocol uploads (any module's mount tree) get the registry
    // error envelope; everything else gets the generic API JSON envelope.
    let is_registry_path = registry::is_registry_mount_path(&path, &state.plugins);
    if verdict == BodyLimitVerdict::InvalidLength {
        tracing::debug!(method = %request.method(), %path, "invalid content-length rejected");
        return Ok(if is_registry_path {
            crate::error_response::registry_error_into_response(Errors::size_invalid(None))
        } else {
            (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": { "code": "BAD_REQUEST", "message": "invalid content-length" }
                })),
            )
                .into_response()
        });
    }
    let limit = state.env.registry.max_upload_bytes;
    tracing::debug!(method = %request.method(), %path, limit, "oversized request rejected");
    let message = format!("request body exceeds {limit} bytes");
    Ok(if is_registry_path {
        crate::error_response::registry_error_into_response(RegistryError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            RegistryErrorCode::SizeInvalid,
            message,
        ))
    } else {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(serde_json::json!({
                "error": { "code": "PAYLOAD_TOO_LARGE", "message": message }
            })),
        )
            .into_response()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 1000;

    #[test]
    fn parses_digits_only_and_rejects_otherwise() {
        assert_eq!(parse_content_length(Some("42")), Ok(Some(42)));
        assert_eq!(parse_content_length(Some(" 7 ")), Ok(Some(7)));
        assert_eq!(parse_content_length(None), Ok(None));
        assert_eq!(parse_content_length(Some("")), Err(InvalidContentLength));
        assert_eq!(parse_content_length(Some("4x2")), Err(InvalidContentLength));
        assert_eq!(parse_content_length(Some("-1")), Err(InvalidContentLength));
        assert_eq!(parse_content_length(Some("1.5")), Err(InvalidContentLength));
    }

    #[test]
    fn at_or_under_the_limit_is_allowed() {
        assert_eq!(body_limit_verdict(LIMIT, None), BodyLimitVerdict::Allow);
        assert_eq!(body_limit_verdict(LIMIT, Some("1000")), BodyLimitVerdict::Allow);
    }

    #[test]
    fn over_the_limit_is_rejected() {
        assert_eq!(body_limit_verdict(LIMIT, Some("1001")), BodyLimitVerdict::TooLarge);
    }

    #[test]
    fn explicit_app_paths_cover_api_health_and_module_app_routes() {
        let registry = crate::test_support::empty_registry();
        assert!(is_explicit_app_path("/api", &registry));
        assert!(is_explicit_app_path("/api/v1/orgs", &registry));
        assert!(is_explicit_app_path("/healthz", &registry));
        assert!(is_explicit_app_path("/readyz", &registry));
        assert!(!is_explicit_app_path("/npm/acme/pkg", &registry));
    }

    #[tokio::test]
    async fn raw_request_bodies_are_hard_limited() {
        let request = axum::http::Request::new(axum::body::Body::from("four"));
        let body = limit_request_body(request, 3).into_body();
        assert!(axum::body::to_bytes(body, usize::MAX).await.is_err());

        let request = axum::http::Request::new(axum::body::Body::from("four"));
        let body = limit_request_body(request, 4).into_body();
        let bytes = axum::body::to_bytes(body, usize::MAX).await;
        assert!(matches!(bytes, Ok(ref value) if value == "four"));
    }
}
