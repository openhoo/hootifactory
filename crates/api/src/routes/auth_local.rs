//! Local (password) auth routes. Port of `apps/api/src/routes/auth-local-routes.ts`
//! + the `/methods` endpoint from `auth.ts`.

use std::sync::Arc;

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use types::Principal;

use crate::error_response::ApiError;
use crate::routes::audit::{self, AuditEntry};
use crate::routes::auth_helpers;
use crate::routes::auth_schemas::{LoginBody, NormalizedRegisterBody, RegisterBody};
use crate::routes::auth_throttle::ThrottledPasswordAuthResult;
use crate::routes::validation::validate_json_body;
use crate::state::AppState;

fn too_many(retry_after: i64, message: &str) -> Response {
    let mut response =
        (StatusCode::TOO_MANY_REQUESTS, axum::Json(json!({ "error": message }))).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

fn internal_error_response() -> Response {
    ApiError::http(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", "internal server error")
        .into_response()
}

/// GET /api/auth/methods — advertise the enabled login methods (`/methods`).
pub async fn methods(State(state): State<AppState>) -> Response {
    let oidc = if auth_helpers::oidc_config(&state).is_some() {
        json!({
            "enabled": true,
            "name": state.env.oidc.name,
            "startUrl": "/api/auth/oidc/start",
        })
    } else {
        json!({ "enabled": false })
    };
    (
        StatusCode::OK,
        axum::Json(json!({
            "password": true,
            "registration": state.env.auth.allow_registration,
            "oidc": oidc,
        })),
    )
        .into_response()
}

/// Shared breached-password choke point (`breachedPasswordRejection`);
/// fail-open on HIBP outages by design.
pub async fn breached_password_rejection(state: &AppState, password: &str) -> Option<Response> {
    let breached = auth::is_breached_password(
        &state.env,
        password,
        auth::BreachedPasswordCheckDeps {
            fetch: None,
            enabled: None,
            timeout_ms: None,
            on_check_failure: None,
        },
    )
    .await;
    if !breached {
        return None;
    }
    tracing::warn!("password rejected by breached-password check");
    Some(
        (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": auth::BREACHED_PASSWORD_MESSAGE })))
            .into_response(),
    )
}

async fn parse_registration_request(
    request: axum::http::Request<axum::body::Body>,
) -> Result<NormalizedRegisterBody, Response> {
    let headers = request.headers().clone();
    let body: RegisterBody =
        validate_json_body(&headers, request.into_body(), "invalid registration request").await?;
    body.normalized().map_err(|message| {
        ApiError::http(StatusCode::BAD_REQUEST, "BAD_REQUEST", message).into_response()
    })
}

async fn validate_registration_attempt(
    state: &AppState,
    body: &NormalizedRegisterBody,
) -> Result<(), Response> {
    let throttle = crate::routes::auth_throttle::consume_registration_attempt(
        state,
        &body.username,
        &body.email,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    if let Some(retry_after) = throttle.throttled {
        tracing::warn!(retry_after, "registration rejected by throttle");
        return Err(too_many(retry_after, "too many registration attempts, try again later"));
    }
    if let Some(response) = breached_password_rejection(state, &body.password).await {
        tracing::warn!("registration rejected for breached password");
        return Err(response);
    }
    Ok(())
}

async fn registration_success_response(state: &AppState, user: db::UserRow) -> Response {
    let mut response = (
        StatusCode::CREATED,
        axum::Json(json!({
            "user": { "id": user.id, "username": user.username, "email": user.email }
        })),
    )
        .into_response();
    // includeUserAgent: false parity — no UA captured at registration.
    if let Err(err) =
        auth_helpers::create_request_session(state, &mut response, user.id, None, None).await
    {
        tracing::warn!(error = %err, "session creation after registration failed");
    }
    tracing::info!(user_id = %user.id, "user registered");
    response
}

async fn create_registration(state: &AppState, body: NormalizedRegisterBody) -> Response {
    let input = auth::CreateLocalUserInput {
        username: body.username,
        email: body.email,
        password: body.password,
        display_name: Some(body.display_name),
    };
    match auth::create_local_user(&state.db, &input).await {
        Ok(user) => registration_success_response(state, user).await,
        Err(auth::AuthError::Db(err)) if hooti_core::is_unique_violation(&err) => {
            tracing::warn!("registration rejected for duplicate username or email");
            (
                StatusCode::CONFLICT,
                axum::Json(json!({ "error": "username or email already taken" })),
            )
                .into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "user creation failed");
            internal_error_response()
        }
    }
}

/// POST /api/auth/register.
pub async fn register(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    if !state.env.auth.allow_registration {
        tracing::warn!("registration rejected because it is disabled");
        return (StatusCode::FORBIDDEN, axum::Json(json!({ "error": "registration is disabled" })))
            .into_response();
    }
    let body = match parse_registration_request(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    if let Err(response) = validate_registration_attempt(&state, &body).await {
        return response;
    }
    create_registration(&state, body).await
}

/// POST /api/auth/login.
pub async fn login(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let ip = crate::request_ip::request_client_ip(&state.env, &request);
    let headers = request.headers().clone();
    let body: LoginBody =
        match validate_json_body(&headers, request.into_body(), "invalid login request").await {
            Ok(body) => body,
            Err(response) => return response,
        };
    let body = match body.normalized() {
        Ok(body) => body,
        Err(message) => {
            return ApiError::http(StatusCode::BAD_REQUEST, "BAD_REQUEST", message).into_response();
        }
    };

    let result = match crate::routes::auth_throttle::authenticate_user_password_with_throttle(
        &state,
        &body.username,
        &body.password,
        &ip,
    )
    .await
    {
        Ok(result) => result,
        Err(err) => return err.into_response(),
    };
    match result {
        ThrottledPasswordAuthResult::Throttled { retry_after } => {
            audit::audit(
                &state,
                None,
                None,
                AuditEntry {
                    action: "auth.login".to_owned(),
                    result: Some(audit::AUDIT_FAILURE),
                    ip: Some(ip.clone()),
                    detail: Some(json!({ "username": body.username, "reason": "rate_limited" })),
                    ..AuditEntry::default()
                },
            );
            too_many(retry_after, "too many login attempts, try again later")
        }
        ThrottledPasswordAuthResult::Invalid { failure } => {
            audit::audit(
                &state,
                None,
                None,
                AuditEntry {
                    action: "auth.login".to_owned(),
                    result: Some(audit::AUDIT_FAILURE),
                    ip: Some(ip.clone()),
                    detail: Some(json!({
                        "username": body.username,
                        "attempts": failure.count,
                        "resetAt": chrono::DateTime::from_timestamp_millis(failure.reset_at_ms)
                            .map(|t| t.to_rfc3339())
                            .unwrap_or_default(),
                    })),
                    ..AuditEntry::default()
                },
            );
            (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": "invalid credentials" })))
                .into_response()
        }
        ThrottledPasswordAuthResult::Authenticated(principal) => {
            let Principal::User { user_id, username } = principal.clone() else {
                return internal_error_response();
            };
            audit::audit(
                &state,
                None,
                None,
                AuditEntry {
                    action: "auth.login".to_owned(),
                    result: Some(audit::AUDIT_SUCCESS),
                    resource_type: Some("user".to_owned()),
                    resource_id: Some(user_id.to_string()),
                    ip: Some(ip.clone()),
                    principal: Some(principal),
                    ..AuditEntry::default()
                },
            );
            let mut response = (
                StatusCode::OK,
                axum::Json(json!({ "user": { "id": user_id, "username": username } })),
            )
                .into_response();
            if let Err(err) =
                auth_helpers::create_request_session(&state, &mut response, user_id, None, None)
                    .await
            {
                tracing::warn!(error = %err, "session creation after login failed");
            }
            response
        }
    }
}

/// POST /api/auth/logout.
pub async fn logout(State(state): State<AppState>, headers: axum::http::HeaderMap) -> Response {
    if let Some(secret) = auth_helpers::read_session_cookie(&headers)
        && let Err(err) = auth::revoke_session(&state.db, &secret).await
    {
        tracing::warn!(error = %err, "session revocation failed");
    } else {
        tracing::info!("session revoked or absent");
    }
    let mut response = (StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response();
    auth_helpers::delete_session_cookie(&mut response);
    response
}

/// GET /api/auth/me — session- or token-authenticated principal echo. The
/// authenticate layer has already resolved the principal into extensions.
pub async fn me(Extension(principal): Extension<Arc<Principal>>) -> Response {
    if principal.is_anonymous() {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "authenticated": false })))
            .into_response();
    }
    (StatusCode::OK, axum::Json(json!({ "authenticated": true, "principal": principal })))
        .into_response()
}
