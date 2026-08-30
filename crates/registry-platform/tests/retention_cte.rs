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

struct Fixture {
    org_id: uuid::Uuid,
    repo_id: uuid::Uuid,
    package_id: uuid::Uuid,
    version_ids: Vec<uuid::Uuid>,
}

async fn create_fixture(db: &db::Db) -> Fixture {
    let fixture_id = uuid::Uuid::new_v4().simple().to_string();
    let org_slug = format!("retention-it-{fixture_id}");
    let repo_name = format!("retention-repo-{fixture_id}");
    let (org_id,) = sqlx::query_as(
        "INSERT INTO organizations (slug, display_name) VALUES ($1, 'Retention IT') RETURNING id",
    )
    .bind(org_slug)
    .fetch_one(db.pool())
    .await
    .unwrap();
    let (repo_id,) = sqlx::query_as(
        "INSERT INTO repositories (org_id, name, module_id, mount_path, storage_prefix) \
         VALUES ($1, $2, 'npm', $3, $1::text) RETURNING id",
    )
    .bind(org_id)
    .bind(&repo_name)
    .bind(format!("npm/{repo_name}"))
    .fetch_one(db.pool())
    .await
    .unwrap();
    let (package_id,) = sqlx::query_as(
        "INSERT INTO packages (org_id, repository_id, name) \
         VALUES ($1, $2, 'ret-pkg') RETURNING id",
    )
    .bind(org_id)
    .bind(repo_id)
    .fetch_one(db.pool())
    .await
    .unwrap();
    let mut version_ids = Vec::new();
    for i in 0..5u32 {
        let (id,) = sqlx::query_as(
            "INSERT INTO package_versions \
                 (org_id, package_id, version, metadata, size_bytes, created_at) \
             VALUES ($1, $2, $3, '{}', 0, now() + ($4 * interval '1 second')) RETURNING id",
        )
        .bind(org_id)
        .bind(package_id)
        .bind(format!("1.0.{i}"))
        .bind(i64::from(i))
        .fetch_one(db.pool())
        .await
        .unwrap();
        version_ids.push(id);
    }
    sqlx::query("INSERT INTO version_tags (package_id, tag, version_id) VALUES ($1, 'latest', $2)")
        .bind(package_id)
        .bind(version_ids[4])
        .execute(db.pool())
        .await
        .unwrap();
    Fixture { org_id, repo_id, package_id, version_ids }
}

async fn assert_retention_state(db: &db::Db, fixture: &Fixture) {
    let live: Vec<(String,)> = sqlx::query_as(
        "SELECT version FROM package_versions \
         WHERE package_id = $1 AND deleted_at IS NULL ORDER BY version",
    )
    .bind(fixture.package_id)
    .fetch_all(db.pool())
    .await
    .unwrap();
    let names: std::collections::BTreeSet<String> = live.into_iter().map(|(v,)| v).collect();
    assert_eq!(names, ["1.0.3".to_owned(), "1.0.4".to_owned()].into_iter().collect());

    let latest: Option<(Option<String>,)> =
        sqlx::query_as("SELECT latest_version FROM packages WHERE id = $1")
            .bind(fixture.package_id)
            .fetch_optional(db.pool())
            .await
            .unwrap();
    assert_eq!(latest.and_then(|(version,)| version), Some("1.0.4".to_owned()));
    let tag: Option<(String,)> = sqlx::query_as(
        "SELECT pv.version FROM version_tags vt \
         JOIN package_versions pv ON pv.id = vt.version_id \
         WHERE vt.package_id = $1 AND vt.tag = 'latest'",
    )
    .bind(fixture.package_id)
    .fetch_optional(db.pool())
    .await
    .unwrap();
    assert_eq!(tag.map(|(version,)| version), Some("1.0.4".to_owned()));
}

async fn delete_fixture(db: &db::Db, fixture: Fixture) {
    sqlx::query("DELETE FROM packages WHERE id = $1")
        .bind(fixture.package_id)
        .execute(db.pool())
        .await
        .ok();
    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(fixture.repo_id)
        .execute(db.pool())
        .await
        .ok();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(fixture.org_id)
        .execute(db.pool())
        .await
        .ok();
}

#[tokio::test]
async fn retention_prunes_beyond_keep_last_n_and_recreates_latest() {
    let Some(db) = connect().await else { return };
    let fixture = create_fixture(&db).await;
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

    assert_eq!(fixture.version_ids.len(), 5);
    let pruned = registry_platform::apply_retention(
        &db,
        storage.as_ref(),
        fixture.repo_id,
        2,
        &EXTRACT_NONE,
        0,
    )
    .await
    .unwrap();

    assert_eq!(pruned, 3, "five versions minus keepLastN=2");
    assert_retention_state(&db, &fixture).await;
    delete_fixture(&db, fixture).await;
    drop(EnqueueScanInput::default());
}
