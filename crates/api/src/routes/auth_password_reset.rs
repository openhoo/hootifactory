//! Password reset routes. Port of
//! `apps/api/src/routes/auth-password-reset-routes.ts` +
//! `auth-password-reset.ts` (email job construction).

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use email::EmailJob;
use serde_json::json;

use crate::error_response::ApiError;
use crate::routes::audit::{self, AuditEntry};
use crate::routes::auth_helpers;
use crate::routes::auth_local::breached_password_rejection;
use crate::routes::auth_schemas::{PasswordResetConfirmBody, PasswordResetRequestBody};
use crate::routes::validation::validate_json_body;
use crate::state::AppState;

/// Build the reset-email job (`createPasswordResetEmail`): mint a one-time
/// auth-email token and wrap its secret into the password-reset template.
pub async fn create_password_reset_email(
    state: &AppState,
    user_id: uuid::Uuid,
    email: &str,
) -> Result<EmailJob, String> {
    let ttl_seconds = i64::try_from(state.env.auth.password_reset_ttl_seconds).unwrap_or(3_600);
    let created = auth::create_auth_email_token(
        &state.db,
        &auth::CreateAuthEmailTokenInput {
            purpose: types::AuthEmailTokenPurpose::PasswordReset,
            user_id,
            email: email.to_owned(),
            ttl_seconds,
            metadata: None,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl_seconds)).to_rfc3339();
    let reset_url = auth_helpers::public_url(
        state,
        &format!("/reset-password?token={}", urlencode_component(&created.secret)),
    );
    Ok(EmailJob::PasswordReset {
        to: email.to_owned(),
        expires_at,
        delivery_key: format!("password-reset-{}", created.token.id),
        reset_url,
    })
}

fn urlencode_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn retry_after_response(retry_after: i64, message: &str) -> Response {
    let mut response =
        (StatusCode::TOO_MANY_REQUESTS, axum::Json(json!({ "error": message }))).into_response();
    if let Ok(value) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

fn ok_true() -> Response {
    (StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response()
}

fn internal_error() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({ "error": "internal server error" })))
        .into_response()
}

async fn parse_reset_request(
    request: axum::http::Request<axum::body::Body>,
) -> Result<PasswordResetRequestBody, Response> {
    let headers = request.headers().clone();
    validate_json_body(&headers, request.into_body(), "invalid password reset request").await
}

async fn enforce_reset_request_throttle(
    state: &AppState,
    email: &str,
    ip: &str,
) -> Result<(), Response> {
    let throttle = crate::routes::auth_throttle::consume_password_reset_request(state, email, ip)
        .await
        .map_err(IntoResponse::into_response)?;
    if let Some(retry_after) = throttle.throttled {
        tracing::warn!(ip, retry_after, "password reset request rejected by throttle");
        return Err(retry_after_response(
            retry_after,
            "too many password reset requests, try again later",
        ));
    }
    Ok(())
}

fn audit_reset_email(
    state: &AppState,
    user_id: uuid::Uuid,
    ip: &str,
    result: types::AuditResult,
    detail: Option<serde_json::Value>,
) {
    audit::audit(
        state,
        None,
        None,
        AuditEntry {
            action: "auth.password_reset_email".to_owned(),
            result: Some(result),
            resource_type: Some("user".to_owned()),
            resource_id: Some(user_id.to_string()),
            ip: Some(ip.to_owned()),
            detail,
            ..AuditEntry::default()
        },
    );
}

async fn queue_password_reset_email(state: &AppState, user: auth::PasswordResetUser, ip: &str) {
    let job = match create_password_reset_email(state, user.id, &user.email).await {
        Ok(job) => job,
        Err(err) => {
            tracing::error!(user_id = %user.id, error = %err, "password reset token creation failed");
            return;
        }
    };
    record_reset_email_delivery(state, user.id, ip, auth_helpers::enqueue_email(state, &job).await);
}

fn record_reset_email_delivery(
    state: &AppState,
    user_id: uuid::Uuid,
    ip: &str,
    delivery: Result<(), String>,
) {
    match delivery {
        Ok(()) => {
            tracing::info!(%user_id, "password reset email queued");
            audit_reset_email(state, user_id, ip, audit::AUDIT_SUCCESS, None);
        }
        Err(err) => {
            tracing::error!(%user_id, error = %err, "password reset email failed");
            audit_reset_email(
                state,
                user_id,
                ip,
                audit::AUDIT_FAILURE,
                Some(json!({ "error": err })),
            );
        }
    }
}

async fn process_reset_request(state: &AppState, email: &str, ip: &str) {
    match auth::find_password_reset_user(&state.db, email).await {
        Ok(Some(user)) => queue_password_reset_email(state, user, ip).await,
        Ok(None) => {
            // Timing normalizer: unknown/inactive emails cost equivalent
            // throwaway work so responses cannot enumerate accounts.
            if let Err(err) = auth::dummy_password_reset_work(&state.db).await {
                tracing::error!(error = %err, "password reset dummy work failed");
            }
        }
        Err(err) => {
            // Swallow like the dummy-work branch so a transient DB error can't
            // reopen the account-existence side channel with a 500.
            tracing::error!(error = %err, "password reset user lookup failed");
        }
    }
}

/// POST /api/auth/password-reset/request.
pub async fn request_reset(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let ip = crate::request_ip::request_client_ip(&state.env, &request);
    let body = match parse_reset_request(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = enforce_reset_request_throttle(&state, &body.email, &ip).await {
        return response;
    }

    if !state.env.email.enabled {
        tracing::debug!("password reset request ignored because email is disabled");
        return ok_true();
    }

    process_reset_request(&state, &body.email, &ip).await;
    ok_true()
}

async fn parse_reset_confirmation(
    request: axum::http::Request<axum::body::Body>,
) -> Result<PasswordResetConfirmBody, Response> {
    let headers = request.headers().clone();
    let body: PasswordResetConfirmBody =
        validate_json_body(&headers, request.into_body(), "invalid password reset confirmation")
            .await?;
    body.validated().map_err(|message| {
        ApiError::http(StatusCode::BAD_REQUEST, "BAD_REQUEST", message).into_response()
    })
}

async fn apply_password_reset(
    state: &AppState,
    body: &PasswordResetConfirmBody,
) -> Result<uuid::Uuid, Response> {
    match auth::reset_password_with_token(&state.db, &body.token, &body.password).await {
        Ok(Some(reset)) => Ok(reset.user_id),
        Ok(None) => Err((
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "invalid or expired reset token" })),
        )
            .into_response()),
        Err(err) => {
            tracing::error!(error = %err, "password reset confirm failed");
            Err(internal_error())
        }
    }
}

/// POST /api/auth/password-reset/confirm. One definition only — the earlier
/// mangled duplicate was removed in this rewrite.
pub async fn confirm_reset(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let body = match parse_reset_confirmation(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    // Checked before the token is consumed so a rejected password leaves the
    // reset token valid for another attempt.
    if let Some(response) = breached_password_rejection(&state, &body.password).await {
        tracing::warn!("password reset confirmation rejected for breached password");
        return response;
    }

    let user_id = match apply_password_reset(&state, &body).await {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    tracing::info!(%user_id, "password reset confirmed");
    audit::audit(
        &state,
        None,
        None,
        AuditEntry {
            action: "auth.password_reset_confirm".to_owned(),
            result: Some(audit::AUDIT_SUCCESS),
            resource_type: Some("user".to_owned()),
            resource_id: Some(user_id.to_string()),
            ..AuditEntry::default()
        },
    );
    ok_true()
}
