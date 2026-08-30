//! Router-level smoke for the SSR UI against a live database (gated on
//! `DATABASE_URL`, mirroring the api crate's router_smoke): proves route
//! precedence over the catch-all, the anonymous redirect matrix, CSRF
//! enforcement, and template rendering end-to-end through the real router.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;
use http_body_util::BodyExt;
use tower::ServiceExt;

struct NullBlobStore;

#[async_trait::async_trait]
impl storage::BlobStore for NullBlobStore {
    async fn exists(&self, _digest: &str) -> storage::Result<bool> {
        Ok(false)
    }
    async fn stat(&self, _key: &str) -> storage::Result<Option<storage::BlobStat>> {
        Ok(None)
    }
    async fn get_bytes(&self, _key: &str) -> storage::Result<bytes::Bytes> {
        Err(storage::StorageError::NotFound)
    }
    fn get_stream(
        &self,
        _key: &str,
    ) -> futures::stream::BoxStream<'static, storage::Result<bytes::Bytes>> {
        unreachable!("unused in web smoke")
    }
    async fn put_bytes(
        &self,
        _key: &str,
        _data: bytes::Bytes,
        _known_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        unreachable!("unused in web smoke")
    }
    async fn put_stream(
        &self,
        _key: &str,
        _stream: aws_smithy_types::byte_stream::ByteStream,
        _expected_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        unreachable!("unused in web smoke")
    }
    async fn delete(&self, _key: &str) -> storage::Result<()> {
        Ok(())
    }
    async fn presign_get(
        &self,
        _key: &str,
        _expires_in: std::time::Duration,
    ) -> storage::Result<String> {
        unreachable!("unused in web smoke")
    }
    async fn copy(&self, _from: &str, _to: &str) -> storage::Result<()> {
        Ok(())
    }
}

async fn state() -> Option<web::state::WebState> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) => url,
        Err(_) => {
            eprintln!("DATABASE_URL not set; skipping web router smoke");
            return None;
        }
    };
    let env = config::Env::load_from([
        ("NODE_ENV", "test"),
        ("SESSION_SECRET", "test-session-secret-value-0123456789abcdef"),
        ("DATABASE_URL", database_url.as_str()),
    ])
    .expect("smoke env fixture must validate");
    let db = db::Db::connect(&env.db).await.expect("smoke test requires a reachable DATABASE_URL");
    db.run_migrations().await.expect("migrations");
    Some(web::state::WebState::new(
        env,
        db,
        Arc::new(NullBlobStore),
        Arc::new(registry::RegistryPluginRegistry::new()),
        None,
    ))
}

#[tokio::test]
async fn anonymous_pages_redirect_and_login_renders() {
    let Some(state) = state().await else { return };
    let router = web::router(state);

    // GET /login renders the auth shell.
    let response = router
        .clone()
        .oneshot(axum::http::Request::builder().uri("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec())
        .unwrap();
    assert!(body.contains("Sign in to continue"));
    assert!(body.contains("name=\"_csrf\""));

    // Anonymous GET of the create form redirects like every app page.
    let response = router
        .clone()
        .oneshot(
            axum::http::Request::builder().uri("/repositories/new").body(Body::empty()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);

    // GET / bounces anonymously to /login?returnTo=%2F.
    let response = router
        .clone()
        .oneshot(axum::http::Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
    let location = response.headers()["location"].to_str().unwrap();
    assert_eq!(location, "/login?returnTo=%2F");

    // /repositories likewise.
    let response = router
        .oneshot(axum::http::Request::builder().uri("/repositories").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn post_without_csrf_token_is_rejected() {
    let Some(state) = state().await else { return };
    let router = web::router(state);
    let response = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/login")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("username=a&password=b"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn static_assets_serve() {
    let Some(state) = state().await else { return };
    let router = web::router(state);
    for path in ["/static/styles.css", "/static/theme.js"] {
        let response = router
            .clone()
            .oneshot(axum::http::Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK, "{path}");
    }
}
