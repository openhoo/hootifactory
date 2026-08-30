//! `web` — the server-rendered management UI (Axum + Askama), merged INTO the
//! api binary as a module crate (ARCHITECTURE-RUST.md §2). Replaces the React
//! SPA (`apps/web`) with SSR pages that call the Rust service layer directly
//! (auth::*, direct SQL mirroring the platform_bridge patterns).
//!
//! Session-cookie auth (`hoot_session`) is reused; every mutation is a POST
//! form carrying a double-submit CSRF token (`hoot_csrf` cookie + `_csrf`
//! hidden field); authorization is enforced with the shared `auth::Authorizer`
//! machinery before rendering edit affordances AND on every POST; audit rows
//! mirror the `/api/v1` mutations.

pub mod access;
pub mod assets;
pub mod auth_pages;
pub mod context;
pub mod csrf;
pub mod dashboard;
pub mod error;
pub mod forms;
pub mod grants;
pub mod org;
pub mod queries;
pub mod repositories;
pub mod session;
pub mod state;
pub mod templates;
pub mod tokens;

/// Assemble the SSR router. Mounted by the api bootstrap so the page routes
/// take precedence over the registry catch-all fallback.
pub fn router(state: state::WebState) -> axum::Router {
    use axum::routing::{get, post};

    axum::Router::new()
        // Auth pages.
        .route("/login", get(auth_pages::login_get).post(auth_pages::login_post))
        .route("/ui/first-org", post(org::first_org))
        .route("/register", get(auth_pages::register_get).post(auth_pages::register_post))
        .route(
            "/forgot-password",
            get(auth_pages::forgot_password_get).post(auth_pages::forgot_password_post),
        )
        .route(
            "/reset-password",
            get(auth_pages::reset_password_get).post(auth_pages::reset_password_post),
        )
        .route("/logout", post(auth_pages::logout_post))
        // App pages.
        .route("/", get(dashboard::dashboard))
        .route("/ui/org-switch", post(org::org_switch))
        .route("/ui/theme", post(org::theme_switch))
        .route("/repositories", get(repositories::repositories_list))
        .route(
            "/repositories/new",
            get(repositories::repository_new_page).post(repositories::repository_create),
        )
        .route("/repositories/{repo_id}", get(repositories::repository_detail))
        .route("/repositories/{repo_id}/settings", post(repositories::repository_settings_update))
        .route("/repositories/{repo_id}/upstreams", post(repositories::upstream_add))
        .route("/repositories/{repo_id}/upstreams/delete", post(repositories::upstream_remove))
        .route("/repositories/{repo_id}/members", post(repositories::member_add))
        .route("/repositories/{repo_id}/members/delete", post(repositories::member_remove))
        .route("/repositories/{repo_id}/retention/apply", post(repositories::retention_apply))
        .route("/tokens", get(tokens::tokens_page))
        .route("/tokens/create", post(tokens::token_create))
        .route("/tokens/revoke", post(tokens::token_revoke))
        .route("/access", get(access::access_page))
        .route("/access/users/create", post(access::user_create))
        .route("/access/users/active", post(access::user_active))
        .route("/access/users/password", post(access::user_password_reset))
        .route("/access/members/add", post(access::member_add))
        .route("/access/members/remove", post(access::member_remove))
        .route("/access/groups/create", post(access::group_create))
        .route("/access/groups/delete", post(access::group_delete))
        .route("/access/groups/members/add", post(access::group_member_add))
        .route("/access/groups/members/remove", post(access::group_member_remove))
        .route("/access/groups/permissions", post(access::group_permissions_replace))
        .route("/static/styles.css", get(assets::styles_css))
        .route("/static/theme.js", get(assets::theme_js))
        .layer(axum::middleware::from_fn(security_headers))
        .layer(axum::middleware::from_fn(ensure_connect_info))
        .with_state(state)
}

async fn ensure_connect_info(
    mut request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if request.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().is_none() {
        // Standalone router tests do not have a TCP make-service. Production
        // receives the real peer from the API server before this layer.
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([0, 0, 0, 0], 0))));
    }
    next.run(request).await
}

/// Security headers for SSR pages: the api's global header layer does not
/// wrap the merged web router, so the UI sets its own baseline.
async fn security_headers(
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::header::{HeaderName, HeaderValue};
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(HeaderName::from_static("x-frame-options"), HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}
