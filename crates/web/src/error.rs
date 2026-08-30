//! Shared response helpers: error banners (QueryBoundary equivalent), 404 and
//! forbidden pages, redirects with flash messages via query params.

use axum::http::{HeaderMap, header};
use axum::response::{Html, IntoResponse, Redirect, Response};

/// A minimal standalone error page (used where the app shell is unavailable,
/// e.g. anonymous visitors).
#[must_use]
pub fn simple_error_page(title: &str, detail: &str) -> Response {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title} — \
         Hootifactory</title></head><body class=\"error-page\"><h1>{title}</h1>\
         <p>{detail}</p><p><a href=\"/\">Back to dashboard</a></p></body></html>"
    );
    Html(html).into_response()
}

/// `404` page (`Repository not found` / generic).
pub fn not_found(detail: &str) -> Response {
    (axum::http::StatusCode::NOT_FOUND, simple_error_page("Not found", detail)).into_response()
}

/// `403` page for authorization failures and CSRF mismatches.
pub fn forbidden(detail: &str) -> Response {
    (axum::http::StatusCode::FORBIDDEN, simple_error_page("Forbidden", detail)).into_response()
}

/// CSRF rejection page (403, stable message).
pub fn csrf_rejected() -> Response {
    forbidden(
        "Your session token was missing or invalid. Go back, reload the page, and try \
               again.",
    )
}

/// Internal-error page (500). Never leaks internals to the browser.
pub fn internal() -> Response {
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        simple_error_page("Something went wrong", "Please try again."),
    )
        .into_response()
}

/// `400` page carrying the same message strings as the api's BAD_REQUEST
/// errors.
pub fn bad_request_banner(detail: &str) -> Response {
    (axum::http::StatusCode::BAD_REQUEST, simple_error_page("Invalid request", detail))
        .into_response()
}

/// Redirect helper that also plants issued cookies (CSRF/session/org/theme).
pub fn redirect_with_cookies(location: &str, cookies: Vec<String>) -> Response {
    let mut response = Redirect::to(location).into_response();
    for cookie in cookies {
        if let Ok(value) = header::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Extract `?error=` / `?notice=` flash values from a query string
/// (`QueryBoundary`-equivalent banners on SSR pages).
#[must_use]
pub fn flash_from_query(query: Option<&str>) -> (Option<String>, Option<String>) {
    let mut error = None;
    let mut notice = None;
    if let Some(query) = query {
        for (key, value) in crate::forms::raw_urlencoded_pairs(query) {
            match key.as_str() {
                "error" => error = Some(value),
                "notice" => notice = Some(value),
                _ => {}
            }
        }
    }
    // Cap banner lengths so a crafted URL cannot flood the layout.
    let cap = |value: Option<String>| value.map(|v| v.chars().take(300).collect());
    (cap(error), cap(notice))
}

/// Standard login notices ported from the TS login page effects.
#[must_use]
pub fn login_notice_text(notice: Option<&str>) -> Option<&'static str> {
    match notice {
        Some("sso_link_email") => Some("Check your email to confirm this sign-in"),
        Some("password_reset") => Some("Your password has been reset"),
        _ => None,
    }
}

/// Standard login errors: OIDC callback failures arrive as `?error=sso*`.
#[must_use]
pub fn login_error_text(error: Option<&str>) -> Option<&'static str> {
    match error {
        Some(value) if value.starts_with("sso") => Some("Single sign-on failed"),
        _ => None,
    }
}

/// Render an askama template into a full HTML response.
pub fn render<T: askama::Template>(template: &T) -> Response {
    match template.render() {
        Ok(body) => Html(body).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "template render failed");
            internal()
        }
    }
}

/// Render with extra Set-Cookie headers attached.
pub fn render_with_cookies<T: askama::Template>(template: &T, cookies: Vec<String>) -> Response {
    let mut response = render(template);
    for cookie in cookies {
        if let Ok(value) = header::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// The request path (path only, no query) used for `returnTo`.
#[must_use]
pub fn request_path(uri: &axum::http::Uri) -> String {
    uri.path().to_owned()
}

/// Convenience: full query string.
#[must_use]
pub fn request_query(uri: &axum::http::Uri) -> Option<String> {
    uri.query().map(str::to_owned)
}

/// Load the theme preference cookie (`hoot_theme`: light|system|dark).
#[must_use]
pub fn theme_preference(headers: &HeaderMap) -> &'static str {
    match crate::session::read_named_cookie(headers, "hoot_theme").as_deref() {
        Some("light") => "light",
        Some("dark") => "dark",
        _ => "system",
    }
}
