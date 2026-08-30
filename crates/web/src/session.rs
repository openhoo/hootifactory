//! Session-cookie resolution and login gating. Port of the SPA's
//! `hoot_session` flow onto `auth::resolve_session`.

use crate::state::{UserCtx, WebState};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};

/// Read a named cookie from request headers (parity with the api helper).
#[must_use]
pub fn read_named_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for pair in headers.get_all(header::COOKIE) {
        let Ok(raw) = pair.to_str() else { continue };
        for part in raw.split(';') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix(name)
                && let Some(value) = rest.strip_prefix('=')
            {
                return Some(value.to_owned());
            }
        }
    }
    None
}

/// Resolve the signed-in user from the `hoot_session` cookie.
pub async fn current_user(state: &WebState, headers: &HeaderMap) -> Option<UserCtx> {
    let secret = read_named_cookie(headers, "hoot_session")?;
    let row = auth::resolve_session(&state.db, &secret).await.ok()??;
    let user = auth::access_users::get_user_by_id(&state.db, row.user_id).await.ok()??;
    if !user.is_active {
        return None;
    }
    Some(UserCtx::from(&user))
}

/// `/login?returnTo=<encoded path>` as an encoded target string.
#[must_use]
pub fn login_redirect_target(current_path: &str) -> String {
    format!(
        "/login?returnTo={}",
        percent_encoding::utf8_percent_encode(current_path, percent_encoding::NON_ALPHANUMERIC)
    )
}

/// A `303 See Other` to `/login?returnTo=<path>` (anonymous page gate).
#[must_use]
pub fn login_redirect(current_path: &str) -> Response {
    Redirect::to(&login_redirect_target(current_path)).into_response()
}

/// Gate an app page: anonymous or stale sessions go to `/login`.
pub async fn require_user(
    state: &WebState,
    headers: &HeaderMap,
    current_path: &str,
) -> Result<UserCtx, Response> {
    match current_user(state, headers).await {
        Some(user) => Ok(user),
        None => Err(login_redirect(current_path)),
    }
}

/// Sanitize a client-supplied `returnTo` into a safe local path
/// (`safeLocalRedirect`): only same-origin absolute paths survive.
#[must_use]
pub fn safe_return_to(raw: Option<&str>) -> String {
    match raw {
        Some(v) if v.starts_with('/') && !v.starts_with("//") && !v.contains('\\') => v.to_owned(),
        _ => "/".to_owned(),
    }
}

/// Build a `Set-Cookie` value for the session cookie (parity with the api
/// `cookie_header`: HttpOnly, SameSite=Lax, Secure in production).
#[must_use]
pub fn session_cookie_value(
    secret: &str,
    expires_at: chrono::DateTime<chrono::Utc>,
    production: bool,
) -> String {
    let secure = if production { "; Secure" } else { "" };
    format!(
        "hoot_session={secret}; Path=/; Expires={}; HttpOnly; SameSite=Lax{secure}",
        expires_at.format("%a, %d %b %Y %H:%M:%S GMT"),
    )
}

/// Delete-cookie header for sign-out.
#[must_use]
pub fn delete_session_cookie_value() -> String {
    "hoot_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax"
        .to_owned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn redirect_matrix_safe_return_to() {
        assert_eq!(safe_return_to(None), "/");
        assert_eq!(safe_return_to(Some("/repositories")), "/repositories");
        assert_eq!(safe_return_to(Some("/tokens?x=1")), "/tokens?x=1");
        // Protocol-relative, foreign schemes, backslashes collapse to "/".
        assert_eq!(safe_return_to(Some("//evil.example")), "/");
        assert_eq!(safe_return_to(Some("https://evil.example")), "/");
        assert_eq!(safe_return_to(Some("javascript:alert(1)")), "/");
        assert_eq!(safe_return_to(Some("")), "/");
    }

    #[test]
    fn anonymous_gate_is_303_to_login_with_return_to() {
        let response = login_redirect("/repositories");
        assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(axum::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location header");
        assert_eq!(location, "/login?returnTo=%2Frepositories");
    }

    #[test]
    fn login_redirect_encodes_special_characters() {
        assert_eq!(
            login_redirect_target("/repositories?q=a b&c=d"),
            "/login?returnTo=%2Frepositories%3Fq%3Da%20b%26c%3Dd"
        );
    }

    #[test]
    fn session_cookie_flags_match_api_parity() {
        let expiry = chrono::DateTime::parse_from_rfc3339("2027-01-02T03:04:05Z").unwrap().into();
        let dev = session_cookie_value("sec", expiry, false);
        assert!(dev.starts_with("hoot_session=sec; Path=/; Expires="));
        assert!(dev.contains("HttpOnly"));
        assert!(dev.contains("SameSite=Lax"));
        assert!(!dev.contains("Secure"));
        assert!(session_cookie_value("sec", expiry, true).contains("Secure"));
    }
}
