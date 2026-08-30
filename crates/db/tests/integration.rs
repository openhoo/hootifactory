//! Integration smoke tests against a real Postgres.
//!
//! Every test SKIPS SILENTLY when `DATABASE_URL` is unset. When set, it must
//! point at an EMPTY database the migrations can own (the tests migrate it and
//! exercise schema/trigger behavior).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use config::DatabaseConfig;
use db::Db;

/// Config fixture; `None` when `DATABASE_URL` is absent (test skips).
fn database_config() -> Option<DatabaseConfig> {
    let url = std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty())?;
    Some(DatabaseConfig {
        url,
        pool_max: 2,
        idle_timeout_seconds: 30,
        max_lifetime_seconds: 1800,
        connection_timeout_seconds: 10,
        statement_timeout_ms: 30_000,
        idle_in_transaction_session_timeout_ms: 30_000,
    })
}

async fn connect_or_skip() -> Option<Db> {
    let cfg = database_config()?;
    match Db::connect(&cfg).await {
        Ok(db) => Some(db),
        Err(err) => {
            eprintln!("skipping: cannot connect to DATABASE_URL: {err}");
            None
        }
    }
}

#[tokio::test]
async fn migrates_fresh_database_and_is_idempotent() {
    let Some(db) = connect_or_skip().await else { return };
    db.run_migrations().await.expect("first migration run");
    db.run_migrations().await.expect("second migration run must be a no-op");

    let versions: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(db.pool())
        .await
        .expect("migration ledger readable");
    assert_eq!(versions, 1, "exactly the single baseline migration");

    // Enums landed with verbatim values.
    enum_values_present(
        &db,
        "severity",
        &["critical", "high", "medium", "low", "negligible", "unknown"],
    )
    .await;
    enum_values_present(
        &db,
        "scan_status",
        &["pending", "running", "succeeded", "failed", "skipped_dedup"],
    )
    .await;
    enum_values_present(&db, "blob_state", &["active", "pending_delete"]).await;
}

#[tokio::test]
async fn blob_refs_delete_trigger_decrements_refcount() {
    let Some(db) = connect_or_skip().await else { return };
    db.run_migrations().await.expect("migrations");

    let mut tx = db.pool().begin().await.unwrap();
    let result: Result<(), sqlx::Error> = async {
        sqlx::query(
            "INSERT INTO organizations (slug, display_name) VALUES ('trig-org', 'Trig Org')",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO repositories (org_id, name, module_id, mount_path, storage_prefix)
             SELECT id, 'trig-repo', 'docker', 'trig/repo', 'tenants/trig'
             FROM organizations WHERE slug = 'trig-org'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO blobs (digest, size_bytes, storage_key, ref_count)
             VALUES ('sha256:deadbeef', 4, 'blobs/sha2/de/ad/deadbeef', 1)",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO blob_refs (digest, kind, repository_id, scope)
             VALUES ('sha256:deadbeef', 'layer',
                     (SELECT id FROM repositories WHERE mount_path = 'trig/repo'), 'x@1')",
        )
        .execute(&mut *tx)
        .await?;

        // Deleting the ref must decrement ref_count to 0 and flip state to
        // pending_delete with a pending_since stamp (trigger contract).
        sqlx::query("DELETE FROM blob_refs WHERE digest = 'sha256:deadbeef'")
            .execute(&mut *tx)
            .await?;

        let (ref_count, state): (i32, String) = sqlx::query_as(
            "SELECT ref_count, state::text FROM blobs WHERE digest = 'sha256:deadbeef'",
        )
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(ref_count, 0);
        assert_eq!(state, "pending_delete");
        Ok(())
    }
    .await;
    tx.rollback().await.unwrap();
    result.expect("trigger behavior holds");
}

#[tokio::test]
async fn permission_grant_checks_are_enforced() {
    let Some(db) = connect_or_skip().await else { return };
    db.run_migrations().await.expect("migrations");
    let mut tx = db.pool().begin().await.unwrap();
    let result: Result<(), sqlx::Error> = async {
        sqlx::query("INSERT INTO organizations (slug, display_name) VALUES ('ck-org', 'Ck Org')")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO users (email, username) VALUES ('ck@example.com', 'ckuser')")
            .execute(&mut *tx)
            .await?;

        // system.admin requires an org-less, scope-less, USER-subject row;
        // attaching it to an org must violate permission_grants_scoped_ck.
        sqlx::query("SAVEPOINT admin_with_org").execute(&mut *tx).await?;
        let admin_with_org = sqlx::query(
            "INSERT INTO permission_grants (org_id, user_id, permission)
             SELECT o.id, u.id, 'system.admin'
             FROM organizations o, users u
             WHERE o.slug = 'ck-org' AND u.username = 'ckuser'",
        )
        .execute(&mut *tx)
        .await;
        assert!(admin_with_org.is_err(), "system.admin scoped to an org must violate scoped_ck");
        sqlx::query("ROLLBACK TO SAVEPOINT admin_with_org").execute(&mut *tx).await?;

        // num_nonnulls(user_id, group_id, token_id) = 1.
        sqlx::query("SAVEPOINT two_subjects").execute(&mut *tx).await?;
        let two_subjects = sqlx::query(
            "INSERT INTO permission_grants (org_id, user_id, group_id, permission)
             SELECT o.id,
                    '00000000-0000-0000-0000-0000000000a1'::uuid,
                    '00000000-0000-0000-0000-0000000000a2'::uuid,
                    'org.read'
             FROM organizations o WHERE o.slug = 'ck-org'",
        )
        .execute(&mut *tx)
        .await;
        assert!(two_subjects.is_err(), "two subjects must violate one_subject_ck");
        sqlx::query("ROLLBACK TO SAVEPOINT two_subjects").execute(&mut *tx).await?;

        // A valid non-system grant passes both checks.
        sqlx::query(
            "INSERT INTO permission_grants (org_id, user_id, permission)
             SELECT o.id, u.id, 'org.read'
             FROM organizations o, users u
             WHERE o.slug = 'ck-org' AND u.username = 'ckuser'",
        )
        .execute(&mut *tx)
        .await?;
        Ok(())
    }
    .await;
    tx.rollback().await.unwrap();
    result.expect("grant checks behave as specified");
}

/// Assert every expected enum label exists on `type_name`.
async fn enum_values_present(db: &Db, type_name: &str, expected: &[&str]) {
    for label in expected {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_enum e \
             JOIN pg_type t ON t.oid = e.enumtypid \
             WHERE t.typname = $1 AND e.enumlabel = $2",
        )
        .bind(type_name)
        .bind(label)
        .fetch_one(db.pool())
        .await
        .unwrap_or_else(|err| panic!("enum lookup {type_name}.{label}: {err}"));
        assert_eq!(count, 1, "{type_name}.{label} missing");
    }
}
