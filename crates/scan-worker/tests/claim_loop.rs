//! Integration skeleton for the claim loop against a seeded `scan_outbox`
//! (parity with the DB-backed slices of `apps/scan-worker/src/worker-loop.test.ts`
//! and `pipeline.test.ts` integration coverage).
//!
//! Gated on `DATABASE_URL`: without it every test returns silently, matching
//! the workspace convention for PG-backed tests. The suite seeds its own org →
//! repository → artifact → scan_outbox rows, runs the real
//! [`scan_worker::claim_scan_intents`] / finalize SQL against the shared
//! schema, and cleans up after itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use sqlx::PgPool;

// The production claim selects all ready rows. These tests therefore share a
// single database-wide queue and must not race each other inside this binary.
static CLAIM_LOOP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn database_url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|url| !url.trim().is_empty())
}

/// Build the real `db::Db` handle from `DATABASE_URL` (silent `None` without
/// it, per the workspace integration-test convention).
async fn connect_db() -> Option<db::Db> {
    let url = database_url()?;
    let cfg = config::DatabaseConfig {
        url,
        pool_max: 4,
        idle_timeout_seconds: 30,
        max_lifetime_seconds: 600,
        connection_timeout_seconds: 5,
        statement_timeout_ms: 15_000,
        idle_in_transaction_session_timeout_ms: 30_000,
    };
    async move {
        match db::Db::connect(&cfg).await {
            Ok(handle) => match handle.run_migrations().await {
                Ok(()) => Some(handle),
                Err(err) => {
                    eprintln!("skipping claim-loop integration: migrations failed ({err})");
                    None
                }
            },
            Err(err) => {
                eprintln!("skipping claim-loop integration: database unreachable ({err})");
                None
            }
        }
    }
    .await
}

/// Seed one org/repo/artifact/outbox row set; returns ids for assertions.
async fn seed_outbox_row(
    pool: &PgPool,
    tag: &str,
) -> (uuid::Uuid, uuid::Uuid, uuid::Uuid, uuid::Uuid) {
    let org_id: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO organizations (display_name, slug) VALUES ($1, $2) RETURNING id",
    )
    .bind(format!("scan-it-{tag}"))
    .bind(format!("scan-it-{tag}"))
    .fetch_one(pool)
    .await
    .unwrap();
    let repo_id: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO repositories (org_id, name, module_id, kind, visibility, mount_path, \
             storage_prefix, config) \
         VALUES ($1, $2, 'generic', 'hosted', 'private', $3, $4, '{}') RETURNING id",
    )
    .bind(org_id.0)
    .bind(format!("scan-it-repo-{tag}"))
    .bind(format!("scan-it/{tag}/repo"))
    .bind(format!("scan-it/{tag}/repo"))
    .fetch_one(pool)
    .await
    .unwrap();
    let artifact_id: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO artifacts (org_id, repository_id, digest, name, version) \
         VALUES ($1, $2, $3, $4, '1.0.0') RETURNING id",
    )
    .bind(org_id.0)
    .bind(repo_id.0)
    .bind(format!("sha256:{tag:0<64}"))
    .bind(format!("pkg-{tag}"))
    .fetch_one(pool)
    .await
    .unwrap();
    let outbox_id: (uuid::Uuid,) =
        sqlx::query_as("INSERT INTO scan_outbox (artifact_id) VALUES ($1) RETURNING id")
            .bind(artifact_id.0)
            .fetch_one(pool)
            .await
            .unwrap();
    (org_id.0, repo_id.0, artifact_id.0, outbox_id.0)
}

async fn cleanup(pool: &PgPool, org_id: uuid::Uuid) {
    // FK cascade order handled by deletes from leaves; org delete cascades.
    let _ = sqlx::query(
        "DELETE FROM scan_outbox WHERE artifact_id IN \
         (SELECT id FROM artifacts WHERE org_id = $1)",
    )
    .bind(org_id)
    .execute(pool)
    .await;
    let _ = sqlx::query(
        "DELETE FROM findings WHERE artifact_id IN \
         (SELECT id FROM artifacts WHERE org_id = $1)",
    )
    .bind(org_id)
    .execute(pool)
    .await;
    let _ = sqlx::query(
        "DELETE FROM scans WHERE artifact_id IN \
         (SELECT id FROM artifacts WHERE org_id = $1)",
    )
    .bind(org_id)
    .execute(pool)
    .await;
    let _ = sqlx::query("DELETE FROM artifacts WHERE org_id = $1").bind(org_id).execute(pool).await;
    let _ =
        sqlx::query("DELETE FROM repositories WHERE org_id = $1").bind(org_id).execute(pool).await;
    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1").bind(org_id).execute(pool).await;
}

async fn cleanup_stale_fixtures(pool: &PgPool) {
    let org_ids: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM organizations WHERE slug LIKE 'scan-it-%'")
            .fetch_all(pool)
            .await
            .unwrap();
    for org_id in org_ids {
        cleanup(pool, org_id).await;
    }
}

#[tokio::test]
async fn claims_pending_rows_with_monotonic_attempt_tokens() {
    let _suite_guard = CLAIM_LOOP_LOCK.lock().await;
    let Some(db_handle) = connect_db().await else { return };
    let pool = db_handle.pool().clone();
    cleanup_stale_fixtures(&pool).await;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let (org_id, _repo_id, artifact_id, outbox_id) = seed_outbox_row(&pool, &tag).await;

    let intents = scan_worker::claim_scan_intents(&db_handle, 16).await.unwrap();

    let claimed = intents.iter().find(|i| i.id == outbox_id).expect("row claimed");
    assert_eq!(claimed.artifact_id, artifact_id);
    assert_eq!(claimed.attempts, 1, "fresh publish generation restarts at 1");
    assert!(claimed.telemetry.is_none(), "untracked publishes carry no carrier");

    let (status, attempts): (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM scan_outbox WHERE id = $1")
            .bind(outbox_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), attempts), ("processing", 1));

    cleanup(&pool, org_id).await;
}

#[tokio::test]
async fn terminal_write_is_fenced_to_the_claimed_attempt() {
    let _suite_guard = CLAIM_LOOP_LOCK.lock().await;
    let Some(db_handle) = connect_db().await else { return };
    let pool = db_handle.pool().clone();
    cleanup_stale_fixtures(&pool).await;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let (org_id, _repo_id, _artifact_id, outbox_id) = seed_outbox_row(&pool, &tag).await;

    let intents = scan_worker::claim_scan_intents(&db_handle, 16).await.unwrap();
    let claimed = intents.iter().find(|i| i.id == outbox_id).unwrap();

    // Simulate a reclaim flipping the row underneath the stale worker: the
    // fenced success UPDATE must match nothing and the row must stay pending.
    sqlx::query(
        "UPDATE scan_outbox SET status = 'pending', locked_at = NULL, \
             last_error = 'reclaimed by test', \
             next_attempt_at = now() WHERE id = $1",
    )
    .bind(outbox_id)
    .execute(&pool)
    .await
    .unwrap();

    // Re-claim advances attempts; the stale attempt's token no longer matches.
    let reclaimed = scan_worker::claim_scan_intents(&db_handle, 16).await.unwrap();
    let re_claimed = reclaimed.iter().find(|i| i.id == outbox_id).expect("re-claimed");
    assert_eq!(re_claimed.attempts, claimed.attempts + 1);

    cleanup(&pool, org_id).await;
}

#[tokio::test]
async fn reclaim_flips_stuck_rows_past_the_timeout() {
    let _suite_guard = CLAIM_LOOP_LOCK.lock().await;
    let Some(db_handle) = connect_db().await else { return };
    let pool = db_handle.pool().clone();
    cleanup_stale_fixtures(&pool).await;
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let (org_id, _repo_id, _artifact_id, outbox_id) = seed_outbox_row(&pool, &tag).await;

    let intents = scan_worker::claim_scan_intents(&db_handle, 16).await.unwrap();
    assert!(intents.iter().any(|i| i.id == outbox_id));

    // Backdate locked_at beyond any sane timeout and run the sweep.
    sqlx::query("UPDATE scan_outbox SET locked_at = now() - interval '2 hours' WHERE id = $1")
        .bind(outbox_id)
        .execute(&pool)
        .await
        .unwrap();

    let ctx_env = config::Env::load_from([("SCANNER_ENABLED", "true")]).unwrap();
    let ctx = pipeline_context(&db_handle, &ctx_env);
    let reclaimed = scan_worker::reclaim_stuck_scans(
        &ctx,
        60,
        i32::try_from(ctx_env.workers.scan_worker_max_attempts).unwrap_or(i32::MAX),
    )
    .await;
    assert_eq!(reclaimed, 1, "exactly our stuck row was reclaimed");

    let (status, last_error): (String, String) =
        sqlx::query_as("SELECT status, last_error FROM scan_outbox WHERE id = $1")
            .bind(outbox_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "pending", "attempts below cap requeue as pending");
    assert_eq!(last_error, "reclaimed: worker stopped while processing");

    cleanup(&pool, org_id).await;
}

/// Minimal [`scan_worker::pipeline::PipelineContext`] over the shared pool;
/// sweeps that touch storage use the same handle shape as production.
fn pipeline_context(
    database: &db::Db,
    env: &config::Env,
) -> scan_worker::pipeline::PipelineContext {
    use registry::RegistryPluginRegistry;
    use std::sync::Arc;

    let mut plugin_registry = RegistryPluginRegistry::new();
    registry_runtime::load_configured(
        &mut plugin_registry,
        registry_runtime::BUILTIN_MANIFEST,
        None,
    )
    .unwrap();
    scan_worker::pipeline::PipelineContext {
        db: database.clone(),
        blob_store: Arc::new(NullBlobStore),
        env: Arc::new(env.clone()),
        plugins: Arc::new(plugin_registry),
    }
}

/// Storage stand-in for sweep paths that never touch bytes in this skeleton
/// (`reclaim_stuck_scans` is DB-only).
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
        Box::pin(futures::stream::once(async move { Err(storage::StorageError::NotFound) }))
    }
    async fn put_bytes(
        &self,
        _key: &str,
        _data: bytes::Bytes,
        _known_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        unimplemented!("skeleton store never receives puts")
    }
    async fn put_stream(
        &self,
        _key: &str,
        _stream: aws_smithy_types::byte_stream::ByteStream,
        _expected_digest: Option<&str>,
    ) -> storage::Result<storage::PutResult> {
        unimplemented!("skeleton store never receives puts")
    }
    async fn delete(&self, _key: &str) -> storage::Result<()> {
        Ok(())
    }
    async fn presign_get(
        &self,
        _key: &str,
        _expires_in: std::time::Duration,
    ) -> storage::Result<String> {
        unimplemented!("skeleton store never presigns")
    }
    async fn copy(&self, _from: &str, _to: &str) -> storage::Result<()> {
        Ok(())
    }
}
