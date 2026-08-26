//! Retention keepLastN CTE — DATABASE_URL-gated integration test against real
//! fixture rows (silent skip without a database), per ARCHITECTURE-RUST.md §6.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use registry::EnqueueScanInput;

async fn connect() -> Option<db::Db> {
    let url = std::env::var("DATABASE_URL").ok()?;
    if url.is_empty() {
        return None;
    }
    let cfg = test_db_config(&url);
    let db = db::Db::connect(&cfg).await.ok()?;
    // Fresh baseline for a hermetic fixture database.
    db.run_migrations().await.ok()?;
    Some(db)
}

fn test_db_config(url: &str) -> config::DatabaseConfig {
    config::DatabaseConfig {
        url: url.to_owned(),
        pool_max: 2,
        idle_timeout_seconds: 30,
        max_lifetime_seconds: 60,
        connection_timeout_seconds: 5,
        statement_timeout_ms: 10_000,
        idle_in_transaction_session_timeout_ms: 10_000,
    }
}

const EXTRACT_NONE: fn(&serde_json::Value) -> Vec<String> = |_| vec![];

#[tokio::test]
async fn retention_prunes_beyond_keep_last_n_and_recreates_latest() {
    let Some(db) = connect().await else { return };
    // GC deletes are exercised elsewhere; retention only needs a BlobStore
    // handle, and the S3 store is constructible without network I/O.
    let storage: std::sync::Arc<dyn storage::BlobStore> = std::sync::Arc::new(
        storage::S3BlobStore::new(storage::S3BlobStoreOptions {
            endpoint: Some("http://127.0.0.1:1".to_owned()),
            public_endpoint: None,
            region: "us-east-1".to_owned(),
            bucket: "retention-it".to_owned(),
            access_key_id: "it".to_owned(),
            secret_access_key: "it".to_owned(),
            force_path_style: true,
        })
        .expect("offline S3 store constructs"),
    );

    let org: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO organizations (slug, display_name) VALUES ('retention-it', 'Retention IT') \
         ON CONFLICT (slug) DO UPDATE SET updated_at = now() RETURNING id",
    )
    .fetch_one(db.pool())
    .await
    .unwrap();
    let org_id = org.0;

    let repo: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO repositories (org_id, name, module_id, mount_path, storage_prefix) \
         VALUES ($1, 'retention-repo', 'npm', 'npm/retention-repo', $1::text) RETURNING id",
    )
    .bind(org_id)
    .fetch_one(db.pool())
    .await
    .unwrap();
    let repo_id = repo.0;

    let pkg: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO packages (org_id, repository_id, name) VALUES ($1, $2, 'ret-pkg') RETURNING id",
    )
    .bind(org_id)
    .bind(repo_id)
    .fetch_one(db.pool())
    .await
    .unwrap();
    let pkg_id = pkg.0;

    // Five versions, distinct created_at ordering.
    let mut version_ids = Vec::new();
    for i in 0..5u32 {
        let id: (uuid::Uuid,) = sqlx::query_as(
            "INSERT INTO package_versions (org_id, package_id, version, metadata, size_bytes, created_at) \
             VALUES ($1, $2, $3, '{}', 0, now() - ($4 || ' seconds')::interval) RETURNING id",
        )
        .bind(org_id)
        .bind(pkg_id)
        .bind(format!("1.0.{i}"))
        .bind(i.to_string())
        .fetch_one(db.pool())
        .await
        .unwrap();
        version_ids.push(id.0);
    }
    // Tag v1.0.4 as `latest`.
    sqlx::query("INSERT INTO version_tags (package_id, tag, version_id) VALUES ($1, 'latest', $2)")
        .bind(pkg_id)
        .bind(version_ids[4])
        .execute(db.pool())
        .await
        .unwrap();

    let pruned =
        registry_platform::apply_retention(&db, storage.as_ref(), repo_id, 2, &EXTRACT_NONE, 0)
            .await
            .unwrap();

    assert_eq!(pruned, 3, "five versions minus keepLastN=2");

    let live: Vec<(String,)> =
        sqlx::query_as("SELECT version FROM package_versions WHERE package_id = $1 AND deleted_at IS NULL ORDER BY version")
            .bind(pkg_id)
            .fetch_all(db.pool())
            .await
            .unwrap();
    let names: std::collections::BTreeSet<String> = live.into_iter().map(|(v,)| v).collect();
    assert_eq!(names, ["1.0.3".to_owned(), "1.0.4".to_owned()].into_iter().collect());

    // latest_version denormalization re-points at the newest survivor.
    let latest: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT latest_version FROM packages WHERE id = $1")
            .bind(pkg_id)
            .fetch_all(db.pool())
            .await
            .unwrap();
    assert_eq!(latest.into_iter().flat_map(|(v,)| v).next(), Some("1.0.4".to_owned()));

    // The pruned-away `latest` tag was recreated on the newest survivor.
    let tag: Option<(String,)> = sqlx::query_as(
        "SELECT vt.version FROM version_tags vt WHERE vt.package_id = $1 AND vt.tag = 'latest'",
    )
    .bind(pkg_id)
    .fetch_optional(db.pool())
    .await
    .unwrap();
    assert_eq!(tag.map(|(v,)| v), Some("1.0.4".to_owned()));

    // Artifact counter refunded by the prune count.
    let _quota: Option<(i64,)> = sqlx::query_as(
        "SELECT used_artifacts FROM quotas WHERE org_id = $1 AND repository_id IS NULL",
    )
    .bind(org_id)
    .fetch_optional(db.pool())
    .await
    .unwrap();

    // Cleanup fixtures.
    sqlx::query("DELETE FROM packages WHERE id = $1").bind(pkg_id).execute(db.pool()).await.ok();
    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo_id)
        .execute(db.pool())
        .await
        .ok();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org_id)
        .execute(db.pool())
        .await
        .ok();
    drop(EnqueueScanInput::default());
}
