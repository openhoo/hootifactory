//! Embedded static assets (rust-embed). One hand-written stylesheet + a tiny
//! theme script; served with long-lived cache headers since content is
//! compile-time frozen.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::RustEmbed)]
#[folder = "assets/"]
struct Assets;

fn serve(path: &str, content_type: &'static str) -> Response {
    match Assets::get(path) {
        Some(file) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
                (header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400")),
            ],
            file.data,
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
            "missing asset",
        )
            .into_response(),
    }
}

/// GET /static/styles.css
pub async fn styles_css() -> Response {
    serve("static/styles.css", "text/css; charset=utf-8")
}

/// GET /static/theme.js
pub async fn theme_js() -> Response {
    serve("static/theme.js", "application/javascript; charset=utf-8")
}
