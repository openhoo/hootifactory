//! Registry write admission: a global in-flight upload byte budget
//! (`enforceRegistryWriteAdmission` + `RegistryWriteAdmission` in
//! `request-safety.ts`). Whole-body writes (POST/PUT/PATCH) outside the
//! explicit app paths reserve their declared Content-Length (conservatively
//! the full upload budget when the length is unknown) against one process-wide
//! counter; exhausted budgets answer 503 with `retry-after`.

use std::sync::Mutex;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::error_response::ApiError;
use crate::middleware::body_limit::parse_content_length;
use crate::state::AppState;

/// Retry-after hint for rejected uploads (`RETRY_AFTER_SECONDS`).
pub const RETRY_AFTER_SECONDS: u64 = 1;

const WHOLE_BODY_WRITE_METHODS: [&str; 3] = ["POST", "PUT", "PATCH"];

/// Process-wide in-flight byte budget (`RegistryWriteAdmission`).
#[derive(Debug)]
pub struct RegistryWriteAdmission {
    max_bytes: u64,
    in_flight_bytes: Mutex<u64>,
}

impl RegistryWriteAdmission {
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self { max_bytes, in_flight_bytes: Mutex::new(0) }
    }

    /// Currently reserved bytes (`currentBytes`).
    #[must_use]
    pub fn current_bytes(&self) -> u64 {
        *self.in_flight_bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Try to reserve `bytes`; returns a RAII release guard on success and
    /// `None` when the reservation would exceed the budget (`tryAcquire`).
    /// A reservation always counts at least one byte.
    pub fn try_acquire(&self, bytes: u64) -> Option<AdmissionPermit<'_>> {
        let reserved = bytes.max(1);
        if reserved > self.max_bytes {
            return None;
        }
        let mut in_flight =
            self.in_flight_bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *in_flight + reserved > self.max_bytes {
            return None;
        }
        *in_flight += reserved;
        Some(AdmissionPermit { admission: self, released: false, reserved })
    }

    /// Release a prior reservation (idempotent).
    fn release(&self, reserved: u64) {
        let mut in_flight =
            self.in_flight_bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *in_flight = in_flight.saturating_sub(reserved);
    }
}

/// RAII guard returned by [`RegistryWriteAdmission::try_acquire`]; drops the
/// reservation when it leaves scope (including across `?`/panics in tests).
#[must_use = "dropping the permit early releases the reserved budget"]
#[derive(Debug)]
pub struct AdmissionPermit<'a> {
    admission: &'a RegistryWriteAdmission,
    released: bool,
    reserved: u64,
}

impl Drop for AdmissionPermit<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.admission.release(self.reserved);
        }
    }
}

/// Whether this request competes for upload capacity (`isRegistryWriteCandidate`):
/// whole-body write methods outside every explicit app path.
#[must_use]
pub fn is_registry_write_candidate(
    method: &str,
    path: &str,
    registry: &registry::RegistryPluginRegistry,
) -> bool {
    WHOLE_BODY_WRITE_METHODS.contains(&method)
        && !crate::middleware::body_limit::is_explicit_app_path(path, registry)
}

/// The pure admission outcome for a candidate request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionVerdict {
    /// Not a whole-body write or an app path: pass through untouched.
    Bypass,
    /// No usable Content-Length: pass through (reserve nothing extra here —
    /// parity keeps TS's conservative full-budget reservation at the layer).
    PassInvalidLength,
    Reject,
}

/// Decide + reserve atomically for testability. `content_length` is the raw
/// header value.
pub fn try_admit<'a>(
    admission: &'a RegistryWriteAdmission,
    content_length: Option<&str>,
) -> Result<Option<AdmissionPermit<'a>>, AdmissionVerdict> {
    let Some(parsed) = parse_content_length(content_length).ok() else {
        return Err(AdmissionVerdict::PassInvalidLength);
    };
    // Unknown length conservatively reserves the entire budget (TS
    // `reserveBytes = contentLength ?? env.REGISTRY_MAX_UPLOAD_BYTES`).
    let reserve = parsed.unwrap_or(admission.max_bytes);
    Ok(admission.try_acquire(reserve))
}

/// The axum layer body (`enforceRegistryWriteAdmission`). MUST sit inside the
/// body-limit layer so oversized declarations are answered before reserving.
pub async fn enforce_registry_write_admission(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    let path = request.uri().path();
    let method = request.method().as_str();
    if !is_registry_write_candidate(method, path, &state.plugins) {
        return Ok(next.run(request).await);
    }
    let content_length = request.headers().get("content-length").and_then(|v| v.to_str().ok());
    let Some(parsed) = parse_content_length(content_length).ok() else {
        return Ok(next.run(request).await);
    };
    let max_inflight = state.env.registry.max_inflight_upload_bytes;
    let reserve = parsed.unwrap_or(state.env.registry.max_upload_bytes);
    let Some(permit) = state.admission.try_acquire(reserve) else {
        tracing::warn!(
            method,
            path,
            reserved_bytes = reserve,
            in_flight_bytes = state.admission.current_bytes(),
            limit = max_inflight,
            "registry write admission rejected"
        );
        let mut response = (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "errors": [{
                    "code": "UNAVAILABLE",
                    "message": "registry upload capacity exhausted; retry later"
                }]
            })),
        )
            .into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str(&RETRY_AFTER_SECONDS.to_string()) {
            response.headers_mut().insert("retry-after", value);
        }
        return Ok(response);
    };
    let _permit = permit;
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::test_support::empty_registry;

    #[test]
    fn only_whole_body_writes_on_non_app_paths_are_candidates() {
        let registry = empty_registry();
        assert!(is_registry_write_candidate("POST", "/npm/acme/pkg", &registry));
        assert!(is_registry_write_candidate("PUT", "/npm/acme/pkg/x/y", &registry));
        assert!(is_registry_write_candidate("PATCH", "/v2/acme/app/blobs/uploads/1", &registry));
        assert!(!is_registry_write_candidate("GET", "/npm/acme/pkg", &registry));
        assert!(!is_registry_write_candidate("DELETE", "/npm/acme/pkg", &registry));
        assert!(!is_registry_write_candidate("POST", "/api/v1/orgs", &registry));
        assert!(!is_registry_write_candidate("POST", "/healthz", &registry));
    }

    #[test]
    fn reservations_track_and_release() {
        let admission = RegistryWriteAdmission::new(1000);
        {
            let permit = admission.try_acquire(400).expect("first reservation fits");
            assert_eq!(admission.current_bytes(), 400);
            drop(permit);
        }
        assert_eq!(admission.current_bytes(), 0);
    }

    #[test]
    fn overbooked_budget_rejects_without_side_effects() {
        let admission = RegistryWriteAdmission::new(1000);
        let first = admission.try_acquire(700).expect("first fits");
        assert!(admission.try_acquire(400).is_none(), "second must not overbook");
        assert_eq!(admission.current_bytes(), 700);
        drop(first);
        assert_eq!(admission.current_bytes(), 0);
        let retry = admission.try_acquire(1000).expect("full budget fits once freed");
        assert_eq!(admission.current_bytes(), 1000);
        drop(retry);
    }

    #[test]
    fn single_reservation_larger_than_budget_is_refused() {
        let admission = RegistryWriteAdmission::new(10);
        assert!(admission.try_acquire(11).is_none());
        assert_eq!(admission.current_bytes(), 0);
    }

    #[test]
    fn zero_byte_reservations_count_one() {
        let admission = RegistryWriteAdmission::new(2);
        let a = admission.try_acquire(0).expect("zero reserves one");
        let b = admission.try_acquire(0).expect("second zero reserves one");
        assert!(admission.try_acquire(0).is_none());
        assert_eq!(admission.current_bytes(), 2);
        drop((a, b));
        assert_eq!(admission.current_bytes(), 0);
    }

    #[test]
    fn unknown_content_length_passes_invalid_marker_through_verdict_path() {
        let admission = RegistryWriteAdmission::new(100);
        let verdict = try_admit(&admission, Some("garbage"));
        assert_eq!(verdict.err(), Some(AdmissionVerdict::PassInvalidLength));
        let ok = try_admit(&admission, Some("50")).expect("fits");
        assert_eq!(admission.current_bytes(), 50);
        drop(ok);
    }

    #[test]
    fn unknown_length_reserves_the_full_budget() {
        let admission = RegistryWriteAdmission::new(100);
        let permit = try_admit(&admission, None).expect("empty budget accepts");
        assert_eq!(admission.current_bytes(), 100);
        drop(permit);
        assert_eq!(admission.current_bytes(), 0);
    }
}
