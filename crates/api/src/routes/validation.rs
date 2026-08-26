//! JSON body/query validation helpers. Port of `apps/api/src/validation.ts` +
//! the v1 variants in `api-v1-responses.ts`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

/// Parsed-or-rejected outcome for request bodies (`ValidationResult<T>`).
pub type ValidationResult<T> = Result<T, Response>;

fn validation_response(message: &str, issues: serde_json::Value) -> Response {
    (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({ "error": message, "issues": issues })))
        .into_response()
}

/// Deserialize a JSON value into a strict contract type; failures render the
/// auth-style envelope `{ error, issues }` (`validateInput`).
// Rejections render a full axum Response by design; boxing would add an
// allocation per rejected request without changing behavior.
#[allow(clippy::result_large_err)]
pub fn validate_input<T: DeserializeOwned>(
    value: serde_json::Value,
    message: &str,
) -> ValidationResult<T> {
    serde_json::from_value(value).map_err(|err| {
        validation_response(message, serde_json::json!([{ "message": err.to_string() }]))
    })
}

/// Read + validate a JSON request body requiring an application/json content
/// type (`validateJsonBody`: 415 on wrong media type, 400 on unparseable JSON).
pub async fn validate_json_body<T: DeserializeOwned>(
    request_headers: &axum::http::HeaderMap,
    body: axum::body::Body,
    message: &str,
) -> ValidationResult<T> {
    let content_type = request_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .map(str::to_lowercase);
    if content_type.as_deref() != Some("application/json") {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            axum::Json(serde_json::json!({ "error": "content-type must be application/json" })),
        )
            .into_response());
    }
    let bytes = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "invalid JSON body" })),
            )
                .into_response());
        }
    };
    let parsed: T = match serde_json::from_slice(&bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Err(validation_response(
                message,
                serde_json::json!([{ "message": err.to_string() }]),
            ));
        }
    };
    Ok(parsed)
}

/// Validate query-string pairs against a contract type (`validateV1(c,
/// schema, c.req.query())`). Numeric strings are accepted by the contract
/// types themselves (z.coerce parity).
#[allow(clippy::result_large_err)]
pub fn validate_query<T: DeserializeOwned>(
    query_pairs: &[(String, String)],
    message: &str,
) -> ValidationResult<T> {
    let map: serde_json::Map<String, serde_json::Value> = query_pairs
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect();
    validate_input(serde_json::Value::Object(map), message)
}

/// The v1 error envelope helper (`errorResponse`).
pub fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": { "code": code, "message": message } })))
        .into_response()
}

/// `{ data }` wrapper (`dataResponse`).
pub fn data_response<T: serde::Serialize>(data: &T, status: StatusCode) -> Response {
    (status, axum::Json(serde_json::json!({ "data": data }))).into_response()
}

/// `{ data, pagination }` wrapper (`listResponse`).
pub fn list_response<T: serde::Serialize>(
    data: &[T],
    pagination: contracts::V1PaginationMeta,
) -> Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "data": data,
            "pagination": pagination,
        })),
    )
        .into_response()
}
