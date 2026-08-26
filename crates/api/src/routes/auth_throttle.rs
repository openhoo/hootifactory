//! Login/registration/password-reset throttling on shared buckets. Port of
//! `apps/api/src/routes/auth-throttle.ts` onto `auth::throttle`.

use types::Principal;

use crate::error_response::ApiError;
use crate::state::AppState;

const LOGIN_IDENTITY_SCOPE: &str = "login:identity";
const LOGIN_CLIENT_SCOPE: &str = "login:client";
const REGISTRATION_USERNAME_SCOPE: &str = "registration:username";
const REGISTRATION_EMAIL_SCOPE: &str = "registration:email";
const PASSWORD_RESET_IDENTITY_SCOPE: &str = "password-reset:identity";
const PASSWORD_RESET_CLIENT_SCOPE: &str = "password-reset:client";
const OIDC_LINK_IDENTITY_SCOPE: &str = "oidc-link:identity";
const OIDC_LINK_CLIENT_SCOPE: &str = "oidc-link:client";

/// A consumed bucket snapshot (`AuthThrottleBucket`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthThrottleBucket {
    pub count: i32,
    /// Unix millis, parity with the TS epoch-millis shape.
    pub reset_at_ms: i64,
}

/// Shared throttle outcome (`SharedBucket` in the TS): optional retry-after
/// seconds plus the consumed bucket snapshot.
#[derive(Debug)]
pub struct SharedBucket {
    /// Retry-after seconds when the bucket is throttled.
    pub throttled: Option<i64>,
    pub bucket: AuthThrottleBucket,
}

impl From<auth::SharedAuthThrottleBucket> for AuthThrottleBucket {
    fn from(bucket: auth::SharedAuthThrottleBucket) -> Self {
        Self { count: bucket.count, reset_at_ms: bucket.reset_at_ms }
    }
}

fn throttle_key(identity: &str, ip: &str) -> String {
    format!("{}\0{}", identity.trim().to_lowercase(), ip)
}

fn identity_key(identity: &str) -> String {
    identity.trim().to_lowercase()
}

/// One consume attempt against a named scope; `None` on DB error surfaces as
/// an internal error by the callers that must fail closed.
async fn consume(
    state: &AppState,
    scope: &str,
    key: &str,
    window_seconds: i64,
    max_attempts: i32,
) -> Result<SharedBucket, ApiError> {
    let result = auth::consume_shared_auth_throttle_bucket(
        &state.db,
        &auth::ConsumeThrottleInput { scope, key, window_seconds, max_attempts, now: None },
    )
    .await
    .map_err(internal)?;
    Ok(match result {
        auth::SharedAuthThrottleResult::NotThrottled { bucket } => {
            SharedBucket { throttled: None, bucket: AuthThrottleBucket::from(bucket) }
        }
        auth::SharedAuthThrottleResult::Throttled { retry_after, bucket } => {
            SharedBucket { throttled: Some(retry_after), bucket: AuthThrottleBucket::from(bucket) }
        }
    })
}

fn internal(err: auth::AuthError) -> ApiError {
    tracing::error!(error = %err, "throttle consume failed");
    ApiError::http(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL",
        "internal server error",
    )
}

async fn consume_pair(
    state: &AppState,
    first: (&str, String),
    second: (&str, String),
    window_seconds: i64,
    max_attempts: i32,
) -> Result<SharedBucket, ApiError> {
    let a = consume(state, first.0, &first.1, window_seconds, max_attempts).await?;
    if let Some(retry_after) = a.throttled {
        return Ok(SharedBucket { throttled: Some(retry_after), bucket: a.bucket });
    }
    let b = consume(state, second.0, &second.1, window_seconds, max_attempts).await?;
    if let Some(retry_after) = b.throttled {
        return Ok(SharedBucket { throttled: Some(retry_after), bucket: b.bucket });
    }
    // Parity: the FIRST bucket's snapshot is reported on success.
    Ok(a)
}

/// Client-scoped login attempt (`consumeLoginAttempt`).
pub async fn consume_login_attempt(
    state: &AppState,
    username: &str,
    ip: &str,
) -> Result<SharedBucket, ApiError> {
    consume(
        state,
        LOGIN_CLIENT_SCOPE,
        &throttle_key(username, ip),
        i64::try_from(state.env.auth.login_window_seconds).unwrap_or(900),
        i32::try_from(state.env.auth.login_max_attempts).unwrap_or(5),
    )
    .await
}

/// Identity+client password-reset request throttle (`consumePasswordResetRequest`).
pub async fn consume_password_reset_request(
    state: &AppState,
    email: &str,
    ip: &str,
) -> Result<SharedBucket, ApiError> {
    let (window, max) = password_reset_limits(state);
    consume_pair(
        state,
        (PASSWORD_RESET_IDENTITY_SCOPE, identity_key(email)),
        (PASSWORD_RESET_CLIENT_SCOPE, throttle_key(email, ip)),
        window,
        max,
    )
    .await
}

/// Identity+client OIDC link-email throttle (`consumeOidcLinkEmailRequest`);
/// reuses the password-reset windows per TS.
pub async fn consume_oidc_link_email_request(
    state: &AppState,
    email: &str,
    ip: &str,
) -> Result<SharedBucket, ApiError> {
    let (window, max) = password_reset_limits(state);
    consume_pair(
        state,
        (OIDC_LINK_IDENTITY_SCOPE, identity_key(email)),
        (OIDC_LINK_CLIENT_SCOPE, throttle_key(email, ip)),
        window,
        max,
    )
    .await
}

/// Username+email registration throttle (`consumeRegistrationAttempt`).
pub async fn consume_registration_attempt(
    state: &AppState,
    username: &str,
    email: &str,
) -> Result<SharedBucket, ApiError> {
    let window = i64::try_from(state.env.auth.registration_window_seconds).unwrap_or(3600);
    let max = i32::try_from(state.env.auth.registration_max_attempts).unwrap_or(10);
    consume_pair(
        state,
        (REGISTRATION_USERNAME_SCOPE, identity_key(username)),
        (REGISTRATION_EMAIL_SCOPE, identity_key(email)),
        window,
        max,
    )
    .await
}

fn password_reset_limits(state: &AppState) -> (i64, i32) {
    (
        i64::try_from(state.env.auth.password_reset_window_seconds).unwrap_or(3600),
        i32::try_from(state.env.auth.password_reset_max_attempts).unwrap_or(10),
    )
}

/// Clear both login failure counters after a successful login
/// (`clearLoginFailureAttempt`).
pub async fn clear_login_failure_attempt(state: &AppState, username: &str, ip: &str) {
    let _ = auth::clear_shared_auth_throttle_bucket(
        &state.db,
        LOGIN_IDENTITY_SCOPE,
        &identity_key(username),
    )
    .await;
    let _ = auth::clear_shared_auth_throttle_bucket(
        &state.db,
        LOGIN_CLIENT_SCOPE,
        &throttle_key(username, ip),
    )
    .await;
}

/// Password verification wrapped with the login throttle
/// (`authenticateUserPasswordWithThrottle`). Throttled attempts are rejected
/// BEFORE argon2 runs so the budget caps guesses, not responses.
#[derive(Debug)]
pub enum ThrottledPasswordAuthResult {
    Authenticated(Principal),
    Invalid { failure: AuthThrottleBucket },
    Throttled { retry_after: i64 },
}

pub async fn authenticate_user_password_with_throttle(
    state: &AppState,
    username: &str,
    password: &str,
    ip: &str,
) -> Result<ThrottledPasswordAuthResult, ApiError> {
    let throttle = consume_login_attempt(state, username, ip).await?;
    if let Some(retry_after) = throttle.throttled {
        return Ok(ThrottledPasswordAuthResult::Throttled { retry_after });
    }

    let principal =
        auth::authenticate_user_password(&state.db, username, password).await.map_err(internal)?;
    if let Some(principal @ Principal::User { .. }) = principal {
        clear_login_failure_attempt(state, username, ip).await;
        return Ok(ThrottledPasswordAuthResult::Authenticated(principal));
    }

    let identity_failure = consume(
        state,
        LOGIN_IDENTITY_SCOPE,
        &identity_key(username),
        i64::try_from(state.env.auth.login_window_seconds).unwrap_or(900),
        i32::try_from(state.env.auth.login_max_attempts).unwrap_or(5),
    )
    .await?;
    Ok(ThrottledPasswordAuthResult::Invalid { failure: identity_failure.bucket })
}
