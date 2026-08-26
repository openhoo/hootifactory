//! Router smoke test: the full axum router builds from real seams and serves
//! `/healthz` with 200. Gated on `DATABASE_URL` (state wiring needs a real
//! pool + queue); skipped otherwise. Contract: ARCHITECTURE-RUST.md §3 "Health".

#![allow(clippy::expect_used)]
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use aws_smithy_types::byte_stream::ByteStream;
use bytes::Bytes;
use futures::stream;
use tower::ServiceExt;

use api::AppState;

/// In-memory no-op blob store (the health smoke never touches blobs).
#[derive(Debug, Clone, Copy, Default)]
struct NullBlobStore;

#[async_trait]
impl storage::BlobStore for NullBlobStore {
    async fn exists(&self, _digest: &str) -> storage::Result<bool> {
        Ok(false)
    }
    async fn stat(&self, _key: &str) -> storage::Result<Option<storage::BlobStat>> {
        Ok(None)
    }
    async fn get_bytes(&self, _key: &str) -> storage::Result<Bytes> {
        Err(storage::StorageError::NotFound)
    }
    fn get_stream(
        &self,
        _key: &str,
    ) -> futures::stream::BoxStream<'static, storage::Result<Bytes>> {
        Box::pin(stream::once(async { Err(storage::StorageError::NotFound) }))
    }
    async fn put_bytes(
        &self,
        _key: &str,
        _data: Bytes,
        _known_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        Err(storage::StorageError::NotFound)
    }
    async fn put_stream(
        &self,
        _key: &str,
        _stream: ByteStream,
        _expected_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        Err(storage::StorageError::NotFound)
    }
    async fn delete(&self, _key: &str) -> storage::Result<()> {
        Ok(())
    }
    async fn presign_get(&self, _key: &str, _expires_in: Duration) -> storage::Result<String> {
        Err(storage::StorageError::NotFound)
    }
    async fn copy(&self, _from: &str, _to: &str) -> storage::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn router_builds_and_healthz_serves_200() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL not set; skipping router smoke test");
        return;
    };
    let env = config::Env::load_from([
        ("NODE_ENV", "test"),
        ("SESSION_SECRET", "test-session-secret-value-0123456789abcdef"),
        ("DATABASE_URL", database_url.as_str()),
    ])
    .expect("smoke env fixture must validate");
    let db = db::Db::connect(&env.db).await.expect("smoke test requires a reachable DATABASE_URL");
    db.run_migrations().await.expect("smoke test requires a migratable database");
    let queue = queue::Queue::new(db.clone()).await.expect("queue self-migration failed");
    let state = AppState::new(
        env,
        db,
        Arc::new(NullBlobStore),
        queue,
        registry::RegistryPluginRegistry::new(),
    );
    let router = api::bootstrap::build_router(&state);

    let response = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/healthz")
                .body(axum::body::Body::empty())
                .expect("static request"),
        )
        .await
        .expect("router serves healthz");
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}
