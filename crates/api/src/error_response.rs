//! Application error envelope planning. Port of `apps/api/src/error-response.ts`
//! plus the `IntoResponse` glue that replaces the TS `app.onError` handler:
//! `RegistryError` keeps its module-shaped response, everything else renders
//! the object error envelope (`{ error: { code, message }, requestId? }`).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hooti_core::HttpError;
use hooti_core::RegistryError;

const INTERNAL_ERROR_CODE: &str = "INTERNAL";
const INTERNAL_ERROR_MESSAGE: &str = "internal server error";

/// Everything a handler can fail with. `RegistryError` is carried verbatim so
/// the registry/OCI paths keep their array envelope.
#[derive(Debug)]
pub enum ApiError {
    Registry(RegistryError),
    Application(HttpError),
}

impl ApiError {
    #[must_use]
    pub fn http(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Application(HttpError::new(status, code, message))
    }
}

impl From<RegistryError> for ApiError {
    fn from(err: RegistryError) -> Self {
        Self::Registry(err)
    }
}

impl From<HttpError> for ApiError {
    fn from(err: HttpError) -> Self {
        Self::Application(err)
    }
}

/// The planned body/log shape for an application error
/// (`ApplicationErrorResponsePlan`).
#[derive(Debug, Clone)]
pub struct ApplicationErrorResponsePlan {
    pub status: StatusCode,
    pub code: String,
    pub body: serde_json::Value,

    pub log_level_error: bool,
    pub log_message: &'static str,
}

fn safe_status(status: u16) -> StatusCode {
    StatusCode::from_u16(u16::from(status))
        .ok()
        .filter(|s| s.is_client_error() || s.is_server_error())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// Render a [`RegistryError`] as an axum response, preserving its status,
/// headers, and module-appropriate JSON envelope (`RegistryError::toResponse`).
pub(crate) fn registry_error_into_response(err: RegistryError) -> Response {
    let raw = err.to_response(&[]);
    let status = err.status;
    let mut builder = Response::builder().status(status);
    for (name, value) in raw.headers() {
        builder = builder.header(name, value);
    }
    builder
        .body(axum::body::Body::from(raw.into_body()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Mirror of `planApplicationErrorResponse`: 5xx messages are masked unless
/// the error opted into exposure; `/api/v1` omits `requestId` (the web client
/// parses `{ error: { code, message } }` everywhere).
#[must_use]
pub fn plan_application_error_response(
    err: &ApiError,
    path: &str,
    request_id: Option<&str>,
) -> ApplicationErrorResponsePlan {
    let is_api_v1 = path == "/api/v1" || path.starts_with("/api/v1/");
    let (status, code, exposed_message) = match err {
        // Registry errors never reach this planner on the wire (they render
        // via `to_response`); the plan only describes them for logging.
        ApiError::Registry(e) => (e.status, e.code.as_str().to_owned(), Some(e.message.clone())),
        ApiError::Application(e) => (e.status, e.code.clone(), e.expose.then(|| e.message.clone())),
    };
    let status = safe_status(status.as_u16());
    let effective_code = code;
    let message = exposed_message.unwrap_or_else(|| INTERNAL_ERROR_MESSAGE.to_owned());
    let mut body = serde_json::json!({ "error": { "code": effective_code, "message": message } });
    if !is_api_v1
        && let Some(id) = request_id
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("requestId".to_owned(), serde_json::Value::String(id.to_owned()));
    }
    ApplicationErrorResponsePlan {
        status,
        code: effective_code,
        body,
        log_level_error: status.as_u16() >= 500,
        log_message: "application error response",
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Registry(err) => registry_error_into_response(err),
            ApiError::Application(err) => {
                let status = safe_status(err.status.as_u16());
                let code =
                    if err.expose { err.code.clone() } else { INTERNAL_ERROR_CODE.to_owned() };
                let message = if err.expose {
                    err.message.clone()
                } else {
                    INTERNAL_ERROR_MESSAGE.to_owned()
                };
                let body = serde_json::json!({ "error": { "code": code, "message": message } });
                (status, axum::Json(body)).into_response()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn api_v1_paths_omit_request_id_from_the_envelope() {
        let err =
            ApiError::Application(HttpError::new(StatusCode::NOT_FOUND, "NOT_FOUND", "missing"));
        let plan = plan_application_error_response(&err, "/api/v1/orgs/abc", Some("req-1"));
        assert!(plan.body.get("requestId").is_none());
        assert_eq!(plan.body["error"]["code"], "NOT_FOUND");
    }

    #[test]
    fn non_v1_paths_attach_the_request_id() {
        let err =
            ApiError::Application(HttpError::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", "bad"));
        let plan = plan_application_error_response(&err, "/api/auth/login", Some("req-2"));
        assert_eq!(plan.body["requestId"], "req-2");
    }

    #[test]
    fn five_hundred_messages_are_masked_and_logged_as_errors() {
        let err = ApiError::Application(HttpError::with_options(
            StatusCode::INTERNAL_SERVER_ERROR,
            "DB_DOWN",
            "connection refused to db host internal",
            hooti_core::errors::HttpErrorOptions { cause: None, detail: None, expose: Some(false) },
        ));
        let plan = plan_application_error_response(&err, "/api/v1/x", None);
        assert_eq!(plan.body["error"]["message"], INTERNAL_ERROR_MESSAGE);
        assert_eq!(plan.body["error"]["code"], "DB_DOWN");
        assert!(plan.log_level_error);
    }

    #[test]
    fn exposed_five_hundred_messages_pass_through() {
        let err = ApiError::Application(HttpError::with_options(
            StatusCode::BAD_GATEWAY,
            "UPSTREAM",
            "upstream exploded",
            hooti_core::errors::HttpErrorOptions { cause: None, detail: None, expose: Some(true) },
        ));
        let plan = plan_application_error_response(&err, "/healthz", None);
        assert_eq!(plan.body["error"]["message"], "upstream exploded");
    }

    #[test]
    fn out_of_range_statuses_collapse_to_500() {
        let err = ApiError::Application(HttpError::new(
            StatusCode::from_u16(777).unwrap_or(StatusCode::OK),
            "WEIRD",
            "weird",
        ));
        let plan = plan_application_error_response(&err, "/", None);
        assert_eq!(plan.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn registry_errors_render_their_own_envelope() {
        use hooti_core::errors::Errors;
        let err = ApiError::from(Errors::name_unknown(None));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
