//! Module error-envelope rendering per `ErrorResponseKind`.
//!
//! Port of `plugin/errors.ts`: the three module envelope shapes
//! (`registry` | `singleError` | `errorsDetail`), reusing
//! [`hooti_core::errors::RegistryError`] codes.

use axum::body::Body;
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use http::header::CONTENT_TYPE;
use http::{HeaderName, HeaderValue, StatusCode};

use crate::RegistryResponse;
use crate::descriptor::ErrorResponseKind;

/// Rendering input for [`registry_error_response_for_kind`] — the loose shape
/// TS passes as `{ status, code?, message, detail?, headers? }`.
#[derive(Clone, Debug)]
pub struct ErrorEnvelope<'a> {
    pub status: StatusCode,
    pub code: Option<RegistryErrorCode>,
    pub message: &'a str,
    pub detail: Option<&'a serde_json::Value>,
    /// Extra headers propagated onto the error response (e.g.
    /// `www-authenticate`). Invalid names/values are skipped, never fatal.
    pub headers: &'a [(&'a str, &'a str)],
}

impl<'a> ErrorEnvelope<'a> {
    pub fn new(status: StatusCode, message: &'a str) -> Self {
        Self { status, code: None, message, detail: None, headers: &[] }
    }

    pub fn with_code(mut self, code: RegistryErrorCode) -> Self {
        self.code = Some(code);
        self
    }

    pub fn with_detail(mut self, detail: &'a serde_json::Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn with_headers(mut self, headers: &'a [(&'a str, &'a str)]) -> Self {
        self.headers = headers;
        self
    }
}

fn json_response(
    status: StatusCode,
    body: serde_json::Value,
    extra_headers: &[(&str, &str)],
) -> RegistryResponse {
    let body = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut response = http::Response::new(Body::from(body));
    *response.status_mut() = status;
    {
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (name, value) in extra_headers {
            if let (Ok(name), Ok(value)) =
                (HeaderName::try_from(*name), HeaderValue::from_str(value))
            {
                headers.insert(name, value);
            }
        }
    }
    response
}

/// `registryErrorResponseForKind`: render a protocol error in the module's
/// declared envelope shape.
pub fn registry_error_response_for_kind(
    kind: ErrorResponseKind,
    input: ErrorEnvelope<'_>,
) -> RegistryResponse {
    match kind {
        // ansible-galaxy style: the message rides in the `detail` field.
        ErrorResponseKind::ErrorsDetail => json_response(
            input.status,
            serde_json::json!({ "errors": [{ "detail": input.message }] }),
            input.headers,
        ),
        // npm/pypi style: `{ error: "<message>" }`.
        ErrorResponseKind::SingleError => json_response(
            input.status,
            serde_json::json!({ "error": input.message }),
            input.headers,
        ),
        // OCI style; missing codes fall back to DENIED and absent details to
        // null, matching TS exactly.
        ErrorResponseKind::Registry => json_response(
            input.status,
            serde_json::json!({
                "errors": [{
                    "code": input.code.unwrap_or(RegistryErrorCode::Denied).to_string(),
                    "message": input.message,
                    "detail": input.detail.cloned().unwrap_or(serde_json::Value::Null),
                }]
            }),
            input.headers,
        ),
    }
}

/// `registryErrorToModuleResponse`: render a [`RegistryError`] in the given
/// module's envelope shape.
pub fn registry_error_to_module_response(
    kind: ErrorResponseKind,
    err: &RegistryError,
) -> RegistryResponse {
    registry_error_response_for_kind(
        kind,
        ErrorEnvelope {
            status: err.status,
            code: Some(err.code),
            message: &err.message,
            detail: err.detail.as_ref(),
            headers: &[],
        },
    )
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use http::header::WWW_AUTHENTICATE;

    /// Buffer a response body and parse it as JSON (test-only).
    async fn body_json(response: RegistryResponse) -> serde_json::Value {
        let (_, body) = response.into_parts();
        let bytes =
            http_body_util::BodyExt::collect(body).await.expect("test body buffers").to_bytes();
        serde_json::from_slice(&bytes).expect("envelope is JSON")
    }

    #[tokio::test]
    async fn formats_single_error_object_envelope() {
        let res = registry_error_response_for_kind(
            ErrorResponseKind::SingleError,
            ErrorEnvelope::new(StatusCode::FORBIDDEN, "access denied"),
        );
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            res.headers().get(CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json"))
        );
        assert_eq!(body_json(res).await["error"], "access denied");
    }

    #[tokio::test]
    async fn formats_detail_only_error_array() {
        let res = registry_error_response_for_kind(
            ErrorResponseKind::ErrorsDetail,
            ErrorEnvelope::new(StatusCode::UNAUTHORIZED, "authentication required"),
        );
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let body = body_json(res).await;
        assert_eq!(body["errors"][0]["detail"], "authentication required");
        assert!(body["errors"][0].get("code").is_none());
    }

    #[tokio::test]
    async fn formats_oci_registry_errors_from_registry_error() {
        let err = RegistryError::new(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::ManifestUnknown,
            "manifest unknown",
        )
        .with_detail(serde_json::json!({ "reference": "latest" }));
        let res = registry_error_to_module_response(ErrorResponseKind::Registry, &err);
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = body_json(res).await;
        assert_eq!(body["errors"][0]["code"], "MANIFEST_UNKNOWN");
        assert_eq!(body["errors"][0]["message"], "manifest unknown");
        assert_eq!(body["errors"][0]["detail"]["reference"], "latest");
    }

    #[tokio::test]
    async fn registry_kind_falls_back_to_denied_and_null_detail() {
        let res = registry_error_response_for_kind(
            ErrorResponseKind::Registry,
            ErrorEnvelope::new(StatusCode::FORBIDDEN, "nope"),
        );
        let body = body_json(res).await;
        assert_eq!(body["errors"][0]["code"], "DENIED");
        assert_eq!(body["errors"][0]["message"], "nope");
        assert!(body["errors"][0]["detail"].is_null());
    }

    #[tokio::test]
    async fn registry_kind_honors_explicit_code_and_detail() {
        let res = registry_error_response_for_kind(
            ErrorResponseKind::Registry,
            ErrorEnvelope::new(StatusCode::CONFLICT, "bad name")
                .with_code(RegistryErrorCode::NameInvalid)
                .with_detail(&serde_json::json!({ "name": "x/y" })),
        );
        let body = body_json(res).await;
        assert_eq!(body["errors"][0]["code"], "NAME_INVALID");
        assert_eq!(body["errors"][0]["detail"]["name"], "x/y");
    }

    #[test]
    fn headers_are_propagated_for_each_kind() {
        let kinds = [
            ErrorResponseKind::Registry,
            ErrorResponseKind::SingleError,
            ErrorResponseKind::ErrorsDetail,
        ];
        for kind in kinds {
            let res = registry_error_response_for_kind(
                kind,
                ErrorEnvelope::new(StatusCode::UNAUTHORIZED, "m")
                    .with_headers(&[("www-authenticate", "Bearer realm=\"x\"")]),
            );
            assert_eq!(
                res.headers().get(WWW_AUTHENTICATE),
                Some(&HeaderValue::from_static("Bearer realm=\"x\"")),
                "kind {kind:?} must propagate www-authenticate"
            );
        }
    }

    #[test]
    fn invalid_extra_header_values_are_skipped_not_fatal() {
        let res = registry_error_response_for_kind(
            ErrorResponseKind::SingleError,
            ErrorEnvelope::new(StatusCode::BAD_REQUEST, "bad")
                .with_headers(&[("x-good", "ok"), ("x-bad", "bad\nvalue")]),
        );
        assert_eq!(res.headers().get("x-good").unwrap(), "ok");
        assert!(res.headers().get("x-bad").is_none());
    }
}
