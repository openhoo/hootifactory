//! OIDC sign-in routes. Port of `apps/api/src/routes/auth-oidc-routes.ts`
//! (start + callback; the link-confirm flow rides on `auth::oidc` seams).

use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use types::Principal;

use crate::error_response::ApiError;
use crate::routes::audit::{self, AuditEntry};
use crate::routes::auth_helpers;
use crate::state::AppState;

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(axum::http::header::LOCATION, value);
    }
    response
}

fn audit_oidc_failure(state: &AppState, error: &dyn std::fmt::Display) {
    tracing::warn!(error = %error, "OIDC login failed");
    audit::audit(
        state,
        None,
        None,
        AuditEntry {
            action: "auth.oidc_login".to_owned(),
            result: Some(audit::AUDIT_FAILURE),
            detail: Some(json!({ "error": error.to_string() })),
            ..AuditEntry::default()
        },
    );
}

async fn finish_oidc_login(
    state: &AppState,
    expected: &auth::oidc::SignedOidcState,
    claims: &auth::oidc::OidcCallbackClaims,
) -> Response {
    let user = match auth::oidc::sync_oidc_user(
        &state.db,
        claims,
        &auth::oidc::SyncOidcUserOptions::default(),
    )
    .await
    {
        Ok(user) => user,
        Err(err) => {
            audit_oidc_failure(state, &err);
            return redirect(&auth_helpers::login_redirect("sso_failed"));
        }
    };
    let return_to = chrono::DateTime::from_timestamp_millis(expected.expires_at)
        .map(|_| expected.return_to.as_str())
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");
    let mut response = redirect(return_to);
    if let Err(err) =
        auth_helpers::create_request_session(state, &mut response, user.id, None, None).await
    {
        tracing::warn!(error = %err, "session creation after OIDC login failed");
        return redirect(&auth_helpers::login_redirect("sso_failed"));
    }
    tracing::info!(user_id = %user.id, issuer = %claims.issuer, "OIDC login succeeded");
    audit::audit(
        state,
        None,
        None,
        AuditEntry {
            action: "auth.oidc_login".to_owned(),
            result: Some(audit::AUDIT_SUCCESS),
            resource_type: Some("user".to_owned()),
            resource_id: Some(user.id.to_string()),
            detail: Some(json!({
                "issuer": claims.issuer,
                "subject": claims.subject,
                "groups": claims.groups,
            })),
            ..AuditEntry::default()
        },
    );
    response
}

/// GET /api/auth/oidc/start — build the PKCE authorization request, sign the
/// state into the cookie, redirect to the IdP.
pub async fn start(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let Some(config) = auth_helpers::oidc_config(&state) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({ "error": "OIDC is not enabled" })))
            .into_response();
    };
    // The browser-facing URL carries the caller's query string (`returnTo`).
    let uri = request.uri();
    let facing = auth_helpers::browser_facing_url(&state, uri);
    let return_to = facing.query().unwrap_or_default().to_owned();
    let callback = auth_helpers::oidc_callback_url(&state, uri);
    let ttl = i64::try_from(state.env.auth.oidc_link_ttl_seconds).unwrap_or(300);
    match auth::oidc::create_oidc_authorization_request(&config, &callback, &return_to, ttl).await {
        Ok((url, signed)) => {
            let mut response = redirect(url.as_str());
            let expires_at = chrono::DateTime::from_timestamp_millis(signed.expires_at)
                .unwrap_or_else(chrono::Utc::now);
            auth_helpers::set_oidc_state_cookie(
                &mut response,
                &auth::oidc::sign_oidc_state(&signed, &state.env.auth.session_secret),
                expires_at,
                state.env.is_production(),
            );
            response
        }
        Err(err) => {
            tracing::warn!(error = %err, "OIDC authorization request failed");
            redirect(&auth_helpers::login_redirect("sso_failed"))
        }
    }
}

/// GET /api/auth/oidc/callback — verify state, resolve claims, sync the user,
/// issue a session.
pub async fn callback(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Response, ApiError> {
    let Some(config) = auth_helpers::oidc_config(&state) else {
        return Ok(redirect(&auth_helpers::login_redirect("sso_disabled")));
    };
    let headers = request.headers().clone();
    let uri = request.uri().clone();

    let cookie_state = auth_helpers::read_oidc_state_cookie(&headers);
    let verified = auth::oidc::verify_oidc_state(
        cookie_state.as_deref(),
        &state.env.auth.session_secret,
        chrono::Utc::now().timestamp_millis(),
    );
    let Some(expected) = verified else {
        return Ok(redirect(&auth_helpers::login_redirect("sso_state")));
    };

    let claims = match auth::oidc::resolve_oidc_callback_claims(
        &config,
        &auth_helpers::browser_facing_url(&state, &uri),
        &expected,
    )
    .await
    {
        Ok(claims) => claims,
        Err(err) => {
            audit_oidc_failure(&state, &err);
            return Ok(redirect(&auth_helpers::login_redirect("sso_failed")));
        }
    };
    Ok(finish_oidc_login(&state, &expected, &claims).await)
}

// Principal import retained for the session-echo parity of /me consumers.
#[allow(dead_code)]
const _: Option<Principal> = None;
#[allow(dead_code)]
const _: Option<HeaderName> = None;
