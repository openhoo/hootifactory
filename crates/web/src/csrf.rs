//! Double-submit CSRF protection for form posts (`hoot_csrf` cookie + `_csrf`
//! hidden field). The api's Origin-check middleware stays active on merged
//! routes as defense in depth; this module adds the per-form token check the
//! TS SPA relied on same-origin cookies for.

use axum::http::{HeaderMap, HeaderValue, header};
use subtle::ConstantTimeEq;

/// The double-submit CSRF cookie name.
pub const CSRF_COOKIE: &str = "hoot_csrf";

/// The hidden form field carrying the token.
pub const CSRF_FIELD: &str = "_csrf";

/// Issue-or-reuse the CSRF token for a GET render. Returns the token to embed
/// plus, when a fresh cookie must be planted, its `Set-Cookie` value.
#[must_use]
pub fn issue(headers: &HeaderMap) -> (String, Option<String>) {
    if let Some(existing) = read_cookie(headers) {
        return (existing, None);
    }
    let token = auth::random_secret("hoot_csrf_");
    // HttpOnly is fine: the server renders the token into every form.
    let cookie =
        format!("{CSRF_COOKIE}={token}; Path=/; Max-Age=86400; SameSite=Lax{}", "; HttpOnly");
    (token, Some(cookie))
}

/// Attach the issued cookie (if any) to a response under construction.
pub fn attach(headers: &mut axum::http::HeaderMap, issued: &Option<String>) {
    if let Some(value) = issued
        && let Ok(header_value) = HeaderValue::from_str(value)
    {
        headers.append(header::SET_COOKIE, header_value);
    }
}

/// Read the browser's current CSRF cookie.
#[must_use]
pub fn read_cookie(headers: &HeaderMap) -> Option<String> {
    for pair in headers.get_all(header::COOKIE) {
        let Ok(raw) = pair.to_str() else { continue };
        for part in raw.split(';') {
            let part = part.trim();
            if let Some(value) = part.strip_prefix(CSRF_COOKIE) {
                let value = value.strip_prefix('=')?;
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
        }
    }
    None
}

/// The pure double-submit decision: both values present and equal.
#[must_use]
pub fn verified(cookie_token: Option<&str>, form_token: Option<&str>) -> bool {
    match (cookie_token, form_token) {
        (Some(cookie), Some(form)) => {
            !cookie.is_empty()
                && cookie.len() == form.len()
                && cookie.as_bytes().ct_eq(form.as_bytes()).into()
        }
        _ => false,
    }
}

/// Verify a POST against request headers + parsed form pairs; `false` means
/// the handler must reject with 403.
#[must_use]
pub fn verify_request(headers: &HeaderMap, pairs: &[(String, String)]) -> bool {
    let form_token = pairs.iter().find(|(k, _)| k == CSRF_FIELD).map(|(_, v)| v.as_str());
    verify_request_tokens(read_cookie(headers).as_deref(), form_token)
}

/// Testable split of [`verify_request`].
#[must_use]
pub fn verify_request_tokens(cookie_token: Option<&str>, form_token: Option<&str>) -> bool {
    verified(cookie_token, form_token)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn rejects_missing_sides() {
        assert!(!verified(None, Some("x")));
        assert!(!verified(Some("x"), None));
        assert!(!verified(None, None));
        assert!(!verified(Some(""), Some("")));
    }

    #[test]
    fn accepts_matching_pair_only() {
        assert!(verified(Some("abc"), Some("abc")));
        assert!(!verified(Some("abc"), Some("abd")));
        assert!(!verified(Some("abc"), Some("abcd")));
    }

    #[test]
    fn issues_stable_token_when_cookie_present() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("a=b; hoot_csrf=tok123; c=d"));
        let (token, set_cookie) = issue(&headers);
        assert_eq!(token, "tok123");
        assert!(set_cookie.is_none());
    }

    #[test]
    fn plants_fresh_cookie_when_absent() {
        let headers = HeaderMap::new();
        let (token, set_cookie) = issue(&headers);
        assert!(!token.is_empty());
        let cookie = set_cookie.expect("fresh cookie");
        assert!(cookie.contains(&format!("{CSRF_COOKIE}={token}")));
    }
}
