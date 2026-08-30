//! Auth pages: login/register/forgot-password/reset-password/logout. Port of
//! the SPA's `features/auth` flows onto SSR forms calling the same service
//! functions as the `/api/auth` routes.

use std::net::SocketAddr;
use std::sync::OnceLock;

use axum::extract::{ConnectInfo, RawForm, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};

use crate::csrf;
use crate::error::{self, render_with_cookies};
use crate::forms;
use crate::session;
use crate::state::WebState;
use crate::templates::{
    AuthView, ForgotPasswordTemplate, LoginTemplate, RegisterTemplate, ResetPasswordTemplate,
};

/// Login/password-reset throttle scopes mirror the api route buckets.
const LOGIN_IDENTITY_SCOPE: &str = "login:identity";
const LOGIN_CLIENT_SCOPE: &str = "login:client";
const REGISTRATION_USERNAME_SCOPE: &str = "registration:username";
const REGISTRATION_EMAIL_SCOPE: &str = "registration:email";
const PASSWORD_RESET_IDENTITY_SCOPE: &str = "password-reset:identity";
const PASSWORD_RESET_CLIENT_SCOPE: &str = "password-reset:client";

fn request_client_ip(
    state: &WebState,
    headers: &HeaderMap,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
) -> String {
    static TRUSTED_PROXIES: OnceLock<Vec<hooti_core::client_ip::TrustedProxyRange>> =
        OnceLock::new();
    let trusted_proxies = TRUSTED_PROXIES.get_or_init(|| {
        hooti_core::client_ip::compile_trusted_proxies(&state.env.api.trusted_proxies)
    });
    let peer = address.ip().to_string();
    let forwarded_for = headers.get("x-forwarded-for").and_then(|value| value.to_str().ok());
    hooti_core::client_ip::resolve_client_ip(&hooti_core::client_ip::ClientIpSources {
        peer_address: Some(&peer),
        forwarded_for,
        trusted_proxies,
    })
}

async fn breached_password(state: &WebState, password: &str) -> bool {
    auth::is_breached_password(
        &state.env,
        password,
        auth::BreachedPasswordCheckDeps {
            fetch: None,
            enabled: None,
            timeout_ms: None,
            on_check_failure: None,
        },
    )
    .await
}

fn flash_pair(query: &Option<String>) -> (Option<String>, Option<String>) {
    let (raw_error, raw_notice) = error::flash_from_query(query.as_deref());
    let err = raw_error.and_then(|e| {
        if e == "invalid_credentials" {
            Some("Invalid username or password.".to_owned())
        } else {
            error::login_error_text(Some(&e)).map(str::to_owned)
        }
    });
    let notice = raw_notice.and_then(|n| error::login_notice_text(Some(&n))).map(str::to_owned);
    (err, notice)
}

fn query_pairs(query: &Option<String>) -> Vec<(String, String)> {
    forms::raw_urlencoded_pairs(query.as_deref().unwrap_or(""))
}

fn return_to_of(query: &Option<String>) -> String {
    session::safe_return_to(forms::first(&query_pairs(query), "returnTo"))
}

/// GET /login
pub async fn login_get(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let (err, notice) = flash_pair(&query);
    let return_to = return_to_of(&query);
    // A live session skips straight back to the app (the SPA auto-redirected).
    if session::current_user(&state, &headers).await.is_some() {
        return Redirect::to(&return_to).into_response();
    }
    let (token, cookie) = csrf::issue(&headers);
    let template = LoginTemplate {
        auth: AuthView::new(
            &state,
            token,
            "Sign in",
            "The self-hosted artifact foundry",
            "Sign in to continue",
            "Sign in",
            err,
            notice,
            return_to,
        ),
        username_value: String::new(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

/// POST /login — verify credentials, create the session, redirect to
/// `returnTo` (sanitized local path).
pub async fn login_post(
    State(state): State<WebState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let ip = request_client_ip(&state, &headers, connect_info);
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let username = forms::first(&pairs, "username").unwrap_or("").trim().to_owned();
    let password = forms::first(&pairs, "password").unwrap_or("").to_owned();
    let return_to = session::safe_return_to(forms::first(&pairs, "returnTo"));

    if username.is_empty() || password.is_empty() || username.len() > 256 || password.len() > 1_024
    {
        return login_failure_page(&state, &headers, &username, &return_to, &ip);
    }

    // Fixed-window identity+client buckets before argon2 runs (parity with
    // `/api/auth/login`: throttling caps guesses, not responses).
    match consume_login_buckets(&state, &username, &ip).await {
        Ok(Some(retry_after)) => {
            write_login_audit(
                &state,
                None,
                false,
                Some(serde_json::json!({ "username": username, "reason": "rate_limited" })),
                None,
                None,
                Some(ip.clone()),
            );
            return too_many_page(&state, retry_after);
        }
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "login throttle failed");
            return error::internal();
        }
    }

    match auth::authenticate_user_password(&state.db, &username, &password).await {
        Ok(Some(types::Principal::User { user_id, username: name })) => {
            finish_user_login(&state, user_id, name, username, ip, &return_to).await
        }
        Ok(_) => login_failure_page(&state, &headers, &username, &return_to, &ip),
        Err(err) => {
            tracing::error!(error = %err, "login failed");
            error::internal()
        }
    }
}

async fn finish_user_login(
    state: &WebState,
    user_id: uuid::Uuid,
    name: String,
    login_name: String,
    ip: String,
    return_to: &str,
) -> Response {
    let cookie = match create_session_cookie(state, user_id).await {
        Ok(cookie) => cookie,
        Err(err) => {
            tracing::warn!(error = %err, "session creation after login failed");
            return error::internal();
        }
    };
    clear_login_buckets(state, &login_name, &ip).await;
    let principal = types::Principal::User { user_id, username: name.clone() };
    write_login_audit(state, Some(&principal), true, None, Some(user_id), Some(name), Some(ip));
    error::redirect_with_cookies(return_to, vec![cookie])
}

async fn create_session_cookie(state: &WebState, user_id: uuid::Uuid) -> Result<String, String> {
    let created = auth::create_session(&state.db, user_id, auth::CreateSessionOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    Ok(session::session_cookie_value(
        &created.secret,
        created.expires_at,
        state.env.is_production(),
    ))
}

/// Re-render the login page with the invalid-credentials error and an audit
/// row (`auth.login` failure parity with the api route).
fn login_failure_page(
    state: &WebState,
    headers: &HeaderMap,
    username: &str,
    return_to: &str,
    ip: &str,
) -> Response {
    write_login_audit(
        state,
        None,
        false,
        Some(serde_json::json!({ "username": username })),
        None,
        None,
        Some(ip.to_owned()),
    );
    let (token, cookie) = csrf::issue(headers);
    let template = LoginTemplate {
        auth: AuthView::new(
            state,
            token,
            "Sign in",
            "The self-hosted artifact foundry",
            "Sign in to continue",
            "Sign in",
            Some("Invalid username or password.".to_owned()),
            None,
            return_to.to_owned(),
        ),
        username_value: username.to_owned(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

fn too_many_page(state: &WebState, retry_after: i64) -> Response {
    let headers = HeaderMap::new();
    let (token, cookie) = csrf::issue(&headers);
    let template = LoginTemplate {
        auth: AuthView::new(
            state,
            token,
            "Too many attempts",
            "The self-hosted artifact foundry",
            "Too many attempts",
            "Try again later",
            Some(format!("Too many login attempts, try again later ({retry_after}s).")),
            None,
            "/".to_owned(),
        ),
        username_value: String::new(),
    };
    let mut response = render_with_cookies(&template, cookie.into_iter().collect());
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    response
}

fn with_retry_after(mut response: Response, retry_after: i64) -> Response {
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn write_login_audit(
    state: &WebState,
    principal: Option<&types::Principal>,
    ok: bool,
    detail: Option<serde_json::Value>,
    user_id: Option<uuid::Uuid>,
    _username: Option<String>,
    ip: Option<String>,
) {
    let entry = auth::AuditEntry {
        org_id: None,
        action: "auth.login".to_owned(),
        result: if ok { types::AuditResult::Success } else { types::AuditResult::Failure },
        resource_type: user_id.map(|_| "user".to_owned()),
        resource_id: user_id.map(|id| id.to_string()),
        ip,
        detail,
        principal: principal.cloned(),
    };
    let db = state.db.clone();
    tokio::spawn(async move {
        if let Err(err) = auth::write_audit(&db, &entry).await {
            tracing::warn!(error = %err, "login audit write failed");
        }
    });
}

// ---- register ------------------------------------------------------------------

/// GET /register
pub async fn register_get(State(state): State<WebState>, headers: HeaderMap, uri: Uri) -> Response {
    let _ = &uri;
    if !state.env.auth.allow_registration {
        return Redirect::to("/login").into_response();
    }
    let (token, cookie) = csrf::issue(&headers);
    let template = RegisterTemplate {
        auth: AuthView::new(
            &state,
            token,
            "Register",
            "The self-hosted artifact foundry",
            "Create your account",
            "Register",
            None,
            None,
            "/".to_owned(),
        ),
        username_value: String::new(),
        email_value: String::new(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

/// POST /register — same validation/throttle posture as the api route,
/// rendering errors inline instead of JSON.
fn registration_error_page(
    state: &WebState,
    headers: &HeaderMap,
    username: &str,
    email: &str,
    message: String,
    status: StatusCode,
) -> Response {
    let (token, cookie) = csrf::issue(headers);
    let template = RegisterTemplate {
        auth: AuthView::new(
            state,
            token,
            "Register",
            "The self-hosted artifact foundry",
            "Create your account",
            "Register",
            Some(message),
            None,
            "/".to_owned(),
        ),
        username_value: username.to_owned(),
        email_value: email.to_owned(),
    };
    let mut response = render_with_cookies(&template, cookie.into_iter().collect());
    *response.status_mut() = status;
    response
}

async fn create_registered_user(
    state: &WebState,
    headers: &HeaderMap,
    username: String,
    email: String,
    password: String,
) -> Response {
    let input = auth::CreateLocalUserInput {
        username: username.clone(),
        email: email.clone(),
        password,
        display_name: Some(username.clone()),
    };
    match auth::create_local_user(&state.db, &input).await {
        Ok(user) => finish_registered_user(state, user.id).await,
        Err(auth::AuthError::Db(err)) if hooti_core::is_unique_violation(&err) => {
            tracing::warn!("registration rejected for duplicate username or email");
            registration_error_page(
                state,
                headers,
                &username,
                &email,
                "Username or email already taken.".to_owned(),
                StatusCode::CONFLICT,
            )
        }
        Err(err) => {
            tracing::error!(error = %err, "user creation failed");
            error::internal()
        }
    }
}

async fn finish_registered_user(state: &WebState, user_id: uuid::Uuid) -> Response {
    match create_session_cookie(state, user_id).await {
        Ok(cookie) => {
            tracing::info!(%user_id, "user registered");
            error::redirect_with_cookies("/", vec![cookie])
        }
        Err(err) => {
            tracing::warn!(error = %err, "session creation after registration failed");
            Redirect::to("/login").into_response()
        }
    }
}

pub async fn register_post(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    if !state.env.auth.allow_registration {
        return error::forbidden("registration is disabled");
    }
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let username = forms::first(&pairs, "username").unwrap_or("").trim().to_owned();
    let email_addr = forms::first(&pairs, "email").unwrap_or("").trim().to_lowercase();
    let password = forms::first(&pairs, "password").unwrap_or("").to_owned();

    if let Some(message) = validate_registration(&username, &email_addr, &password) {
        return registration_error_page(
            &state,
            &headers,
            &username,
            &email_addr,
            message,
            StatusCode::BAD_REQUEST,
        );
    }
    match consume_registration_buckets(&state, &username, &email_addr).await {
        Ok(Some(retry_after)) => {
            let response = registration_error_page(
                &state,
                &headers,
                &username,
                &email_addr,
                format!("Too many registration attempts, try again later ({retry_after}s)."),
                StatusCode::BAD_REQUEST,
            );
            return with_retry_after(response, retry_after);
        }
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "registration throttle failed");
            return error::internal();
        }
    }
    if breached_password(&state, &password).await {
        tracing::warn!("registration rejected for breached password");
        return registration_error_page(
            &state,
            &headers,
            &username,
            &email_addr,
            auth::BREACHED_PASSWORD_MESSAGE.to_owned(),
            StatusCode::BAD_REQUEST,
        );
    }
    create_registered_user(&state, &headers, username, email_addr, password).await
}

fn validate_registration(username: &str, email: &str, password: &str) -> Option<String> {
    if !(3..=64).contains(&username.len()) {
        return Some("Username must be between 3 and 64 characters.".to_owned());
    }
    if email.len() < 5 || !email.contains('@') || email.contains(' ') {
        return Some("Enter a valid email address.".to_owned());
    }
    if password.len() < 8 || password.len() > 1_024 {
        return Some("Password must be at least 8 characters.".to_owned());
    }
    None
}

// ---- forgot-password -----------------------------------------------------------

/// GET /forgot-password
pub async fn forgot_password_get(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let (token, cookie) = csrf::issue(&headers);
    let template = ForgotPasswordTemplate {
        auth: AuthView::new(
            &state,
            token,
            "Reset password",
            "Hootifactory account recovery",
            "Send reset link",
            "Send reset link",
            None,
            None,
            "/".to_owned(),
        ),
        sent: false,
        email_value: String::new(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

/// POST /forgot-password — always renders the `sent` page regardless of
/// account existence (anti-enumeration parity), minting + queueing the reset
/// mail through the shared queue when the account is real.
fn forgot_password_sent_page(state: &WebState, headers: &HeaderMap) -> Response {
    let (token, cookie) = csrf::issue(headers);
    let template = ForgotPasswordTemplate {
        auth: AuthView::new(
            state,
            token,
            "Reset password",
            "Hootifactory account recovery",
            "Check your inbox",
            "Send reset link",
            None,
            None,
            "/".to_owned(),
        ),
        sent: true,
        email_value: String::new(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

async fn process_forgot_password(state: &WebState, email: &str, ip: &str) {
    if !state.env.email.enabled {
        tracing::debug!("password reset request ignored because email is disabled");
        return;
    }
    match auth::find_password_reset_user(&state.db, email).await {
        Ok(Some(user)) => enqueue_reset_email(state, user.id, &user.email, ip).await,
        Ok(None) => perform_dummy_password_reset_work(state).await,
        Err(err) => {
            // Swallow like the dummy-work branch so a transient DB error can't
            // reopen the account-existence side channel with a 500.
            tracing::error!(error = %err, "password reset user lookup failed");
        }
    }
}

async fn perform_dummy_password_reset_work(state: &WebState) {
    if let Err(err) = auth::dummy_password_reset_work(&state.db).await {
        tracing::error!(error = %err, "password reset dummy work failed");
    }
}

pub async fn forgot_password_post(
    State(state): State<WebState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let ip = request_client_ip(&state, &headers, connect_info);
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let email_raw = forms::first(&pairs, "email").unwrap_or("").trim().to_lowercase();

    match consume_password_reset_buckets(&state, &email_raw, &ip).await {
        Ok(Some(retry_after)) => {
            return with_retry_after(forgot_password_sent_page(&state, &headers), retry_after);
        }
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, "password reset throttle failed");
            return error::internal();
        }
    }

    process_forgot_password(&state, &email_raw, &ip).await;
    forgot_password_sent_page(&state, &headers)
}

async fn create_reset_email_job(
    state: &WebState,
    user_id: uuid::Uuid,
    email: &str,
) -> Result<email::EmailJob, String> {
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
    .map_err(|error| error.to_string())?;
    let expires_at = (chrono::Utc::now() + chrono::Duration::seconds(ttl_seconds)).to_rfc3339();
    let base = state.env.api.app_public_url.trim_end_matches('/');
    Ok(email::EmailJob::PasswordReset {
        to: email.to_owned(),
        expires_at,
        delivery_key: format!("password-reset-{}", created.token.id),
        reset_url: format!("{base}/reset-password?token={}", urlencode_component(&created.secret)),
    })
}

async fn queue_reset_email_job(state: &WebState, job: &email::EmailJob) -> Result<(), String> {
    let payload = serde_json::to_value(job).map_err(|error| error.to_string())?;
    let queue = state.queue.as_ref().ok_or_else(|| "queue unavailable".to_owned())?;
    queue
        .enqueue(queue::model::EMAIL_SEND, &payload, None)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

async fn audit_reset_email(state: &WebState, user_id: uuid::Uuid, ip: &str, succeeded: bool) {
    let entry = auth::AuditEntry {
        org_id: None,
        action: "auth.password_reset_email".to_owned(),
        result: if succeeded { types::AuditResult::Success } else { types::AuditResult::Failure },
        resource_type: Some("user".to_owned()),
        resource_id: Some(user_id.to_string()),
        ip: Some(ip.to_owned()),
        detail: None,
        principal: None,
    };
    if let Err(err) = auth::write_audit(&state.db, &entry).await {
        tracing::warn!(error = %err, "reset audit write failed");
    }
}

async fn enqueue_reset_email(state: &WebState, user_id: uuid::Uuid, email: &str, ip: &str) {
    let job = match create_reset_email_job(state, user_id, email).await {
        Ok(job) => job,
        Err(err) => {
            tracing::error!(error = %err, "password reset token creation failed");
            return;
        }
    };
    finish_reset_email_queue(state, user_id, ip, queue_reset_email_job(state, &job).await).await;
}

async fn finish_reset_email_queue(
    state: &WebState,
    user_id: uuid::Uuid,
    ip: &str,
    result: Result<(), String>,
) {
    let succeeded = match result {
        Ok(()) => {
            tracing::info!(%user_id, "password reset email queued");
            true
        }
        Err(err) => {
            tracing::error!(error = %err, "password reset email failed");
            false
        }
    };
    audit_reset_email(state, user_id, ip, succeeded).await;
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

// ---- reset-password ------------------------------------------------------------

/// GET /reset-password?token=…
pub async fn reset_password_get(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let pairs = query_pairs(&query);
    let token_value = forms::first(&pairs, "token").unwrap_or("").to_owned();
    let (token, cookie) = csrf::issue(&headers);
    let template = ResetPasswordTemplate {
        auth: AuthView::new(
            &state,
            token,
            "Choose password",
            "Set a new Hootifactory password",
            "Choose a new password",
            "Reset password",
            None,
            None,
            "/".to_owned(),
        ),
        token_present: !token_value.is_empty(),
        token_value,
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

/// POST /reset-password — confirm the reset then bounce to
/// `/login?notice=password_reset`. The page also tells the user the token was
/// scrubbed from the address bar (client-side hygiene note per TS parity).
fn reset_password_error_page(
    state: &WebState,
    headers: &HeaderMap,
    message: String,
    token_present: bool,
    token_value: String,
) -> Response {
    let (token, cookie) = csrf::issue(headers);
    let template = ResetPasswordTemplate {
        auth: AuthView::new(
            state,
            token,
            "Choose password",
            "Set a new Hootifactory password",
            "Choose a new password",
            "Reset password",
            Some(message),
            None,
            "/".to_owned(),
        ),
        token_present,
        token_value,
    };
    let mut response = render_with_cookies(&template, cookie.into_iter().collect());
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

async fn record_password_reset_confirmation(state: &WebState, user_id: uuid::Uuid, ip: String) {
    let entry = auth::AuditEntry {
        org_id: None,
        action: "auth.password_reset_confirm".to_owned(),
        result: types::AuditResult::Success,
        resource_type: Some("user".to_owned()),
        resource_id: Some(user_id.to_string()),
        ip: Some(ip),
        detail: None,
        principal: None,
    };
    if let Err(err) = auth::write_audit(&state.db, &entry).await {
        tracing::warn!(error = %err, "reset confirm audit failed");
    }
}

pub async fn reset_password_post(
    State(state): State<WebState>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let ip = request_client_ip(&state, &headers, connect_info);
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let secret = forms::first(&pairs, "token").unwrap_or("").to_owned();
    let password = forms::first(&pairs, "password").unwrap_or("").to_owned();

    if let Some(response) = validate_reset_password(&state, &headers, &secret, &password).await {
        return response;
    }
    finish_password_reset(&state, &headers, &secret, &password, ip).await
}

async fn validate_reset_password(
    state: &WebState,
    headers: &HeaderMap,
    secret: &str,
    password: &str,
) -> Option<Response> {
    if secret.is_empty() {
        return Some(reset_password_error_page(
            state,
            headers,
            "This reset link is invalid.".to_owned(),
            false,
            String::new(),
        ));
    }
    if !(8..=1_024).contains(&password.len()) {
        return Some(reset_password_error_page(
            state,
            headers,
            "Password must be at least 8 characters.".to_owned(),
            true,
            secret.to_owned(),
        ));
    }
    if breached_password(state, password).await {
        tracing::warn!("password reset confirmation rejected for breached password");
        return Some(reset_password_error_page(
            state,
            headers,
            auth::BREACHED_PASSWORD_MESSAGE.to_owned(),
            true,
            secret.to_owned(),
        ));
    }
    None
}

async fn finish_password_reset(
    state: &WebState,
    headers: &HeaderMap,
    secret: &str,
    password: &str,
    ip: String,
) -> Response {
    match auth::reset_password_with_token(&state.db, secret, password).await {
        Ok(Some(reset)) => {
            tracing::info!(user_id = %reset.user_id, "password reset confirmed");
            record_password_reset_confirmation(state, reset.user_id, ip).await;
            Redirect::to("/login?notice=password_reset").into_response()
        }
        Ok(None) => reset_password_error_page(
            state,
            headers,
            "Invalid or expired reset token.".to_owned(),
            true,
            String::new(),
        ),
        Err(err) => {
            tracing::error!(error = %err, "password reset confirm failed");
            error::internal()
        }
    }
}

// ---- logout --------------------------------------------------------------------

/// POST /logout — revoke the session, drop cookies, back to /login.
pub async fn logout_post(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if let Some(secret) = session::read_named_cookie(&headers, "hoot_session") {
        match auth::revoke_session(&state.db, &secret).await {
            Ok(()) => tracing::info!("session revoked"),
            Err(err) => tracing::warn!(error = %err, "session revocation failed"),
        }
    }
    let cookies = vec![
        session::delete_session_cookie_value(),
        // Drop the org selection like the SPA does on sign-out.
        format!(
            "hoot_org=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT;{} SameSite=Lax",
            if state.env.is_production() { " Secure;" } else { "" }
        ),
    ];
    error::redirect_with_cookies("/login", cookies)
}

// ---- throttle helpers -----------------------------------------------------------

async fn consume_bucket(
    state: &WebState,
    scope: &str,
    key: &str,
    window_seconds: i64,
    max_attempts: i32,
) -> Result<Option<i64>, String> {
    let result = auth::consume_shared_auth_throttle_bucket(
        &state.db,
        &auth::ConsumeThrottleInput { scope, key, window_seconds, max_attempts, now: None },
    )
    .await
    .map_err(|error| error.to_string())?;
    Ok(match result {
        auth::SharedAuthThrottleResult::NotThrottled { .. } => None,
        auth::SharedAuthThrottleResult::Throttled { retry_after, .. } => Some(retry_after),
    })
}

async fn consume_pair(
    state: &WebState,
    first: (&str, String),
    second: (&str, String),
    window_seconds: i64,
    max_attempts: i32,
) -> Result<Option<i64>, String> {
    if let Some(retry_after) =
        consume_bucket(state, first.0, &first.1, window_seconds, max_attempts).await?
    {
        return Ok(Some(retry_after));
    }
    consume_bucket(state, second.0, &second.1, window_seconds, max_attempts).await
}

fn identity_key(identity: &str) -> String {
    identity.trim().to_lowercase()
}

fn client_key(identity: &str, ip: &str) -> String {
    format!("{}\0{ip}", identity_key(identity))
}

/// Identity and trusted-client fixed-window consumption for UI login.
async fn consume_login_buckets(
    state: &WebState,
    username: &str,
    ip: &str,
) -> Result<Option<i64>, String> {
    consume_pair(
        state,
        (LOGIN_IDENTITY_SCOPE, identity_key(username)),
        (LOGIN_CLIENT_SCOPE, client_key(username, ip)),
        i64::try_from(state.env.auth.login_window_seconds).unwrap_or(900),
        i32::try_from(state.env.auth.login_max_attempts).unwrap_or(10),
    )
    .await
}

async fn consume_registration_buckets(
    state: &WebState,
    username: &str,
    email: &str,
) -> Result<Option<i64>, String> {
    consume_pair(
        state,
        (REGISTRATION_USERNAME_SCOPE, identity_key(username)),
        (REGISTRATION_EMAIL_SCOPE, identity_key(email)),
        i64::try_from(state.env.auth.registration_window_seconds).unwrap_or(3600),
        i32::try_from(state.env.auth.registration_max_attempts).unwrap_or(10),
    )
    .await
}

async fn consume_password_reset_buckets(
    state: &WebState,
    email: &str,
    ip: &str,
) -> Result<Option<i64>, String> {
    consume_pair(
        state,
        (PASSWORD_RESET_IDENTITY_SCOPE, identity_key(email)),
        (PASSWORD_RESET_CLIENT_SCOPE, client_key(email, ip)),
        i64::try_from(state.env.auth.password_reset_window_seconds).unwrap_or(3600),
        i32::try_from(state.env.auth.password_reset_max_attempts).unwrap_or(10),
    )
    .await
}

async fn clear_login_buckets(state: &WebState, username: &str, ip: &str) {
    let identity_key = username.trim().to_lowercase();
    let client_key = client_key(username, ip);
    for (scope, key) in
        [(LOGIN_IDENTITY_SCOPE, identity_key.as_str()), (LOGIN_CLIENT_SCOPE, client_key.as_str())]
    {
        if let Err(err) =
            auth::throttle::clear_shared_auth_throttle_bucket(&state.db, scope, key).await
        {
            tracing::debug!(error = %err, "login bucket clear failed");
        }
    }
}
