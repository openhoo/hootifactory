//! The shared registry error vocabulary: codes, [`RegistryError`] with the
//! OCI wire envelope, [`HttpError`], the [`Errors`] factory, and Postgres
//! unique-violation detection.
//!
//! Port of `packages/core/src/errors.ts`.

use std::fmt;

use http::StatusCode;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};

/// Format-neutral and content-addressable registry error codes, copied
/// verbatim from the TS union (including `TOOMANYREQUESTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
pub enum RegistryErrorCode {
    #[serde(rename = "BLOB_UNKNOWN")]
    BlobUnknown,
    #[serde(rename = "BLOB_UPLOAD_INVALID")]
    BlobUploadInvalid,
    #[serde(rename = "BLOB_UPLOAD_UNKNOWN")]
    BlobUploadUnknown,
    #[serde(rename = "DIGEST_INVALID")]
    DigestInvalid,
    #[serde(rename = "MANIFEST_BLOB_UNKNOWN")]
    ManifestBlobUnknown,
    #[serde(rename = "MANIFEST_INVALID")]
    ManifestInvalid,
    #[serde(rename = "MANIFEST_UNKNOWN")]
    ManifestUnknown,
    #[serde(rename = "NAME_INVALID")]
    NameInvalid,
    #[serde(rename = "NAME_UNKNOWN")]
    NameUnknown,
    #[serde(rename = "TAG_INVALID")]
    TagInvalid,
    #[serde(rename = "PAGINATION_NUMBER_INVALID")]
    PaginationNumberInvalid,
    #[serde(rename = "SIZE_INVALID")]
    SizeInvalid,
    #[serde(rename = "UNAUTHORIZED")]
    Unauthorized,
    #[serde(rename = "DENIED")]
    Denied,
    #[serde(rename = "UNSUPPORTED")]
    Unsupported,
    #[serde(rename = "TOOMANYREQUESTS")]
    TooManyRequests,
    #[serde(rename = "NOT_FOUND")]
    NotFound,
}

impl RegistryErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BlobUnknown => "BLOB_UNKNOWN",
            Self::BlobUploadInvalid => "BLOB_UPLOAD_INVALID",
            Self::BlobUploadUnknown => "BLOB_UPLOAD_UNKNOWN",
            Self::DigestInvalid => "DIGEST_INVALID",
            Self::ManifestBlobUnknown => "MANIFEST_BLOB_UNKNOWN",
            Self::ManifestInvalid => "MANIFEST_INVALID",
            Self::ManifestUnknown => "MANIFEST_UNKNOWN",
            Self::NameInvalid => "NAME_INVALID",
            Self::NameUnknown => "NAME_UNKNOWN",
            Self::TagInvalid => "TAG_INVALID",
            Self::PaginationNumberInvalid => "PAGINATION_NUMBER_INVALID",
            Self::SizeInvalid => "SIZE_INVALID",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Denied => "DENIED",
            Self::Unsupported => "UNSUPPORTED",
            Self::TooManyRequests => "TOOMANYREQUESTS",
            Self::NotFound => "NOT_FOUND",
        }
    }
}

impl fmt::Display for RegistryErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for RegistryErrorCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A registry error carrying its HTTP status, wire code, message, and an
/// optional detail payload.
#[derive(Debug, Clone)]
pub struct RegistryError {
    pub status: StatusCode,
    pub code: RegistryErrorCode,
    pub message: String,
    pub detail: Option<Value>,
}

impl RegistryError {
    pub fn new(status: StatusCode, code: RegistryErrorCode, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), detail: None }
    }

    /// Attach a detail payload (builder style).
    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }

    /// The module error JSON envelope:
    /// `{ "errors": [{ code, message, detail }] }` — `detail` serializes as
    /// `null` when absent, matching the TS response shape exactly.
    pub fn to_json(&self) -> Value {
        json!({
            "errors": [{
                "code": self.code,
                "message": self.message,
                "detail": self.detail.clone().unwrap_or(Value::Null),
            }]
        })
    }

    /// Build an `http::Response` with the envelope body. Invalid caller
    /// header names/values are skipped rather than failing the response.
    pub fn to_response(&self, extra_headers: &[(&str, &str)]) -> http::Response<Vec<u8>> {
        let body = serde_json::to_vec(&self.to_json()).unwrap_or_default();
        let mut response = http::Response::new(body);
        *response.status_mut() = self.status;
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
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RegistryError {}

/// Options for [`HttpError::with_options`].
#[derive(Default)]
pub struct HttpErrorOptions {
    pub cause: Option<Box<dyn std::error::Error + Send + Sync>>,
    pub detail: Option<Value>,
    pub expose: Option<bool>,
}

impl fmt::Debug for HttpErrorOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpErrorOptions")
            .field("has_cause", &self.cause.is_some())
            .field("detail", &self.detail)
            .field("expose", &self.expose)
            .finish()
    }
}

/// An HTTP-layer error with an arbitrary string code and exposure flag
/// controlling whether 5xx details may leave the process.
#[derive(Debug)]
pub struct HttpError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub expose: bool,
    pub detail: Option<Value>,
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Clone for HttpError {
    /// The boxed cause is diagnostic-only (mirrors errors.ts): clones drop it
    /// rather than requiring the boxed error to be shareable.
    fn clone(&self) -> Self {
        Self {
            status: self.status,
            code: self.code.clone(),
            message: self.message.clone(),
            expose: self.expose,
            detail: self.detail.clone(),
            cause: None,
        }
    }
}

impl HttpError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        let expose = status.as_u16() < 500;
        Self {
            status,
            code: code.into(),
            message: message.into(),
            expose,
            detail: None,
            cause: None,
        }
    }

    pub fn with_options(
        status: StatusCode,
        code: impl Into<String>,
        message: impl Into<String>,
        options: HttpErrorOptions,
    ) -> Self {
        let mut error = Self::new(status, code, message);
        error.expose = options.expose.unwrap_or(error.expose);
        error.detail = options.detail;
        error.cause = options.cause;
        error
    }

    pub fn cause(&self) -> Option<&(dyn std::error::Error + Send + Sync)> {
        self.cause.as_deref()
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_ref().map(|c| &**c as &(dyn std::error::Error + 'static))
    }
}

/// Factory namespace mirroring the TS `Errors` object; every function builds
/// a [`RegistryError`] with the exact documented status/code/message pair.
#[derive(Debug, Clone, Copy)]
pub struct Errors;

impl Errors {
    pub fn blob_unknown(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::BlobUnknown,
            "blob unknown to registry",
            detail,
        )
    }

    pub fn blob_upload_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::RANGE_NOT_SATISFIABLE,
            RegistryErrorCode::BlobUploadInvalid,
            "blob upload invalid",
            detail,
        )
    }

    pub fn blob_upload_unknown(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::BlobUploadUnknown,
            "blob upload unknown to registry",
            detail,
        )
    }

    pub fn manifest_unknown(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::ManifestUnknown,
            "manifest unknown to registry",
            detail,
        )
    }

    pub fn manifest_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "manifest invalid",
            detail,
        )
    }

    pub fn manifest_blob_unknown(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::ManifestBlobUnknown,
            "manifest references a blob unknown to registry",
            detail,
        )
    }

    pub fn name_unknown(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::NameUnknown,
            "repository name not known to registry",
            detail,
        )
    }

    pub fn name_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid repository name",
            detail,
        )
    }

    pub fn tag_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::TagInvalid,
            "manifest tag did not match URI",
            detail,
        )
    }

    pub fn pagination_number_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::PaginationNumberInvalid,
            "invalid number of results",
            detail,
        )
    }

    pub fn digest_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::DigestInvalid,
            "provided digest did not match uploaded content",
            detail,
        )
    }

    pub fn size_invalid(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::SizeInvalid,
            "provided length did not match content length",
            detail,
        )
    }

    pub fn unauthorized(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::UNAUTHORIZED,
            RegistryErrorCode::Unauthorized,
            "authentication required",
            detail,
        )
    }

    pub fn denied(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::FORBIDDEN,
            RegistryErrorCode::Denied,
            "requested access to the resource is denied",
            detail,
        )
    }

    pub fn unsupported(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::Unsupported,
            "the operation is unsupported",
            detail,
        )
    }

    pub fn not_found(detail: Option<Value>) -> RegistryError {
        Errors::build(StatusCode::NOT_FOUND, RegistryErrorCode::NotFound, "not found", detail)
    }

    // 403, not 413: a quota exhaustion is a persistent account-level refusal,
    // not an oversized-request-body condition that a smaller retry would fix.
    pub fn quota_exceeded(detail: Option<Value>) -> RegistryError {
        Errors::build(
            StatusCode::FORBIDDEN,
            RegistryErrorCode::Denied,
            "storage quota exceeded",
            detail,
        )
    }

    fn build(
        status: StatusCode,
        code: RegistryErrorCode,
        message: &str,
        detail: Option<Value>,
    ) -> RegistryError {
        let mut error = RegistryError::new(status, code, message);
        error.detail = detail;
        error
    }
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Normalize any thrown value into its message for logging.
pub fn error_message(err: impl fmt::Display) -> String {
    err.to_string()
}

/// Normalize any thrown value into a boxed error object.
pub fn as_error<E: Into<BoxError>>(err: E) -> BoxError {
    err.into()
}

/// Detect a Postgres unique-constraint violation (SQLSTATE `23505`).
///
/// Walks up to six levels of the source chain so wrapped driver errors are
/// found, mirroring the TS cause-chain walk.
pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    for _ in 0..6 {
        let Some(e) = current else { break };
        if e.downcast_ref::<sqlx::Error>().is_some_and(|se| match se {
            sqlx::Error::Database(inner) => inner.code().as_deref() == Some("23505"),
            _ => false,
        }) {
            return true;
        }
        if e.to_string().contains("duplicate key value") {
            return true;
        }
        current = e.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_oci_error_responses_with_detail() {
        let response = Errors::manifest_blob_unknown(Some(json!({"missing": ["sha256:abc"]})))
            .to_response(&[("x-test", "1")]);

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers().get("x-test").and_then(|v| v.to_str().ok()), Some("1"));
        assert_eq!(
            serde_json::from_slice::<Value>(response.body()).unwrap_or(Value::Null),
            json!({
                "errors": [{
                    "code": "MANIFEST_BLOB_UNKNOWN",
                    "message": "manifest references a blob unknown to registry",
                    "detail": {"missing": ["sha256:abc"]},
                }]
            })
        );
    }

    #[test]
    fn keeps_error_metadata_on_the_instance() {
        let error = RegistryError::new(StatusCode::FORBIDDEN, RegistryErrorCode::Denied, "nope")
            .with_detail(json!("details"));

        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(error.code, RegistryErrorCode::Denied);
        assert_eq!(error.code.to_string(), "DENIED");
        assert_eq!(error.detail, Some(json!("details")));
        assert_eq!(error.to_string(), "nope");
    }

    #[test]
    fn captures_http_error_metadata_without_exposing_5xx_by_default() {
        let bad_request = HttpError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", "invalid request");
        assert!(bad_request.expose);

        let server_error = HttpError::with_options(
            StatusCode::SERVICE_UNAVAILABLE,
            "DATABASE_UNAVAILABLE",
            "database unavailable",
            HttpErrorOptions {
                detail: Some(json!({"retryable": true})),
                ..HttpErrorOptions::default()
            },
        );
        assert_eq!(server_error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(server_error.code, "DATABASE_UNAVAILABLE");
        assert!(!server_error.expose);
        assert_eq!(server_error.detail, Some(json!({"retryable": true})));
    }

    #[test]
    fn normalizes_unknown_thrown_values_for_logging() {
        assert_eq!(error_message(std::io::Error::other("boom")), "boom");
        assert_eq!(error_message(123u32), "123");
    }

    #[test]
    fn each_errors_factory_builds_documented_status_and_code() {
        type Factory = fn(Option<Value>) -> RegistryError;
        let cases: Vec<(Factory, u16, RegistryErrorCode)> = vec![
            (Errors::blob_unknown, 404, RegistryErrorCode::BlobUnknown),
            (Errors::blob_upload_invalid, 416, RegistryErrorCode::BlobUploadInvalid),
            (Errors::blob_upload_unknown, 404, RegistryErrorCode::BlobUploadUnknown),
            (Errors::manifest_unknown, 404, RegistryErrorCode::ManifestUnknown),
            (Errors::manifest_invalid, 400, RegistryErrorCode::ManifestInvalid),
            (Errors::manifest_blob_unknown, 404, RegistryErrorCode::ManifestBlobUnknown),
            (Errors::name_unknown, 404, RegistryErrorCode::NameUnknown),
            (Errors::name_invalid, 400, RegistryErrorCode::NameInvalid),
            (Errors::tag_invalid, 400, RegistryErrorCode::TagInvalid),
            (Errors::pagination_number_invalid, 400, RegistryErrorCode::PaginationNumberInvalid),
            (Errors::digest_invalid, 400, RegistryErrorCode::DigestInvalid),
            (Errors::size_invalid, 400, RegistryErrorCode::SizeInvalid),
            (Errors::unauthorized, 401, RegistryErrorCode::Unauthorized),
            (Errors::denied, 403, RegistryErrorCode::Denied),
            (Errors::unsupported, 400, RegistryErrorCode::Unsupported),
            (Errors::not_found, 404, RegistryErrorCode::NotFound),
            (Errors::quota_exceeded, 403, RegistryErrorCode::Denied),
        ];

        for (factory, status, code) in cases {
            let error = factory(None);
            assert_eq!(error.status.as_u16(), status, "{code}");
            assert_eq!(error.code, code);
            assert!(!error.message.is_empty());
        }
    }

    #[test]
    fn factories_thread_detail_through_to_the_instance() {
        let detail = json!({"reason": "test"});
        assert_eq!(Errors::blob_unknown(Some(detail.clone())).detail, Some(detail.clone()));
        assert_eq!(Errors::quota_exceeded(Some(detail.clone())).detail, Some(detail));
    }

    #[test]
    fn to_response_defaults_missing_detail_to_null() {
        let response = Errors::not_found(None).to_response(&[]);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            serde_json::from_slice::<Value>(response.body()).unwrap_or(Value::Null),
            json!({"errors": [{"code": "NOT_FOUND", "message": "not found", "detail": null}]})
        );
    }

    #[test]
    fn unique_violation_detection_walks_sources() {
        let not_found = sqlx::Error::RowNotFound;
        assert!(!is_unique_violation(&not_found));

        // Wrapped io error whose Display carries the Postgres duplicate-key
        // phrase (the SQLSTATE path needs a live database; integration-only).
        let wrapped = sqlx::Error::Io(std::io::Error::other(
            "duplicate key value violates unique constraint",
        ));
        assert!(is_unique_violation(&wrapped));

        let other = sqlx::Error::Io(std::io::Error::other("unique-ish but nope"));
        assert!(!is_unique_violation(&other));
    }
}
