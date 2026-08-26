//! Shared auth-route plumbing: cookie set/delete, session creation, email
//! enqueue, and URL builders. Port of `apps/api/src/routes/auth-helpers.ts`.

use axum::http::HeaderValue;
use chrono::{DateTime, Utc};
use email::EmailJob;

use crate::middleware::authenticate::SESSION_COOKIE;
use crate::state::AppState;

const OIDC_STATE_COOKIE: &str = "hoot_oidc_state";

/// The OIDC provider config resolved from env, or `None` when disabled or
/// incompletely configured (`oidcConfig`).
#[must_use]
pub fn oidc_config(state: &AppState) -> Option<auth::oidc::OidcProviderConfig> {
    auth::oidc::provider_config_from_env(&state.env)
}

/// The request path+query rebased onto `APP_PUBLIC_URL` (`browserFacingUrl`).
#[must_use]
// APP_PUBLIC_URL is env-validated, so the fallback arm is defensive only;
// the literal always parses and the expect cannot fire.
#[allow(clippy::expect_used)]
pub fn browser_facing_url(state: &AppState, request: &axum::http::Uri) -> url::Url {
    let pq = request.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let base = format!("{}/", state.env.api.app_public_url.trim_end_matches('/'));
    match url::Url::parse(&base) {
        Ok(base) => base.join(pq.trim_start_matches('/')).unwrap_or(base),
        // APP_PUBLIC_URL is validated at env load, so this arm is defensive
        // only; the literal always parses.
        Err(_) => url::Url::parse("http://localhost/").expect("static fallback URL parses"),
    }
}

/// Absolute OIDC callback URL for the app (`oidcCallbackUrl`): the request
/// origin with the callback path and no query/hash.
#[must_use]
pub fn oidc_callback_url(state: &AppState, request: &axum::http::Uri) -> String {
    let mut url = browser_facing_url(state, request);
    url.set_path("/api/auth/oidc/callback");
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

/// `/login?error=…` redirect target (`loginRedirect`).
#[must_use]
pub fn login_redirect(error: &str) -> String {
    format!("/login?error={}", urlencode(error))
}

/// `/login?notice=…` redirect target (`loginNoticeRedirect`).
#[must_use]
pub fn login_notice_redirect(notice: &str) -> String {
    format!("/login?notice={}", urlencode(notice))
}

/// Absolute app-origin URL for a path (`publicUrl`).
#[must_use]
pub fn public_url(state: &AppState, path: &str) -> String {
    let base = format!("{}/", state.env.api.app_public_url.trim_end_matches('/'));
    match url::Url::parse(&base).and_then(|b| b.join(path.trim_start_matches('/'))) {
        Ok(u) => u.to_string(),
        Err(_) => path.to_owned(),
    }
}

fn urlencode(value: &str) -> String {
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

/// Enqueue an email job onto the durable queue when email is enabled
/// (`enqueueEmail`). Delivery dedup is owned by the mail worker's
/// `email_deliveries` claim table keyed by the job's delivery key.
///
/// Documented deviation from TS: pg-boss per-job retry options
/// (retryLimit/retryBackoff/singletonKey/singletonSeconds) do not exist on the
/// Rust queue seam; retries use the queue's default backoff and idempotency is
/// enforced by the delivery claim instead of a singleton key.
pub async fn enqueue_email(state: &AppState, job: &EmailJob) -> Result<(), String> {
    if !state.env.email.enabled {
        return Ok(());
    }
    let payload = serde_json::to_value(job).map_err(|e| e.to_string())?;
    state
        .queue
        .enqueue(queue::model::EMAIL_SEND, &payload, None)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------

fn cookie_header(
    name: &str,
    value: &str,
    expires_at: DateTime<Utc>,
    production: bool,
    path: &str,
) -> HeaderValue {
    let mut cookie = format!(
        "{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Expires={}",
        expires_at.format("%a, %d %b %Y %H:%M:%S GMT")
    );
    if production {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn delete_cookie_header(name: &str, path: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}=; Path={path}; HttpOnly; SameSite=Lax; Max-Age=0; \
         Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn append_set_cookie(response: &mut axum::response::Response, header: HeaderValue) {
    response.headers_mut().append(axum::http::header::SET_COOKIE, header);
}

/// Read a named cookie from request headers.
#[must_use]
pub fn read_named_cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    crate::middleware::authenticate::read_cookie(headers, name)
}

#[must_use]
pub fn read_oidc_state_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    read_named_cookie(headers, OIDC_STATE_COOKIE)
}

pub fn set_oidc_state_cookie(
    response: &mut axum::response::Response,
    value: &str,
    expires_at: DateTime<Utc>,
    production: bool,
) {
    append_set_cookie(
        response,
        cookie_header(OIDC_STATE_COOKIE, value, expires_at, production, "/api/auth/oidc"),
    );
}

pub fn delete_oidc_state_cookie(response: &mut axum::response::Response) {
    append_set_cookie(response, delete_cookie_header(OIDC_STATE_COOKIE, "/api/auth/oidc"));
}

#[must_use]
pub fn read_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    read_named_cookie(headers, SESSION_COOKIE)
}

pub fn set_session_cookie(
    response: &mut axum::response::Response,
    secret: &str,
    expires_at: DateTime<Utc>,
    production: bool,
) {
    append_set_cookie(response, cookie_header(SESSION_COOKIE, secret, expires_at, production, "/"));
}

pub fn delete_session_cookie(response: &mut axum::response::Response) {
    append_set_cookie(response, delete_cookie_header(SESSION_COOKIE, "/"));
}

/// Create a session row and set the session cookie on the response
/// (`createRequestSession`). `include_user_agent=false` skips UA capture
/// (registration parity).
pub async fn create_request_session(
    state: &AppState,
    response: &mut axum::response::Response,
    user_id: uuid::Uuid,
    ip: Option<String>,
    user_agent: Option<String>,
) -> Result<(), String> {
    let created = auth::create_session(
        &state.db,
        user_id,
        auth::CreateSessionOptions { ttl_seconds: None, ip, user_agent },
    )
    .await
    .map_err(|e| e.to_string())?;
    set_session_cookie(response, &created.secret, created.expires_at, state.env.is_production());
    Ok(())
}
