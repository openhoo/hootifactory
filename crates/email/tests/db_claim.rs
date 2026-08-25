//! Integration tests for the `email_deliveries` claim lifecycle against a
//! real Postgres.
//!
//! SKIPS SILENTLY when `DATABASE_URL` is unset (mirrors crates/db's
//! integration harness). When set, the database must be one migrations can own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::{DateTime, Duration, Utc};
use config::DatabaseConfig;
use db::Db;
use email::{ClaimOutcome, EmailDeliveryPendingError, claim_delivery, mark_sent, rollback_claim};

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

/// Migrate once per test; the baseline migration is idempotent.
async fn migrate_or_skip() -> Option<Db> {
    let db = connect_or_skip().await?;
    db.run_migrations().await.expect("baseline migrations");
    Some(db)
}

fn password_reset_job(key: &str) -> email::EmailJob {
    email::parse_email_job(&serde_json::json!({
        "template": "password_reset",
        "to": "alice@example.test",
        "resetUrl": "https://hoot.example.test/reset-password?token=abc",
        "expiresAt": "2026-06-01T12:00:00.000Z",
        "deliveryKey": key,
    }))
    .unwrap()
}

fn unique_key(label: &str) -> String {
    let nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("it-email-{label}-{nanos}")
}

async fn cleanup(db: &Db) {
    sqlx::query("DELETE FROM email_deliveries WHERE delivery_key LIKE 'it-email-%'")
        .execute(db.pool())
        .await
        .expect("cleanup delete");
}

async fn backdate_claim(db: &Db, key: &str, age_secs: i64) {
    sqlx::query("UPDATE email_deliveries SET updated_at = $2 WHERE delivery_key = $1")
        .bind(key)
        .bind(Utc::now() - Duration::seconds(age_secs))
        .execute(db.pool())
        .await
        .expect("backdate update");
}

async fn sent_at_of(db: &Db, key: &str) -> Option<Option<DateTime<Utc>>> {
    sqlx::query_scalar("SELECT sent_at FROM email_deliveries WHERE delivery_key = $1")
        .bind(key)
        .fetch_optional(db.pool())
        .await
        .expect("sent lookup")
}

#[tokio::test]
async fn claim_send_confirm_cycle_is_idempotent_per_delivery_key() {
    let Some(db) = migrate_or_skip().await else { return };
    cleanup(&db).await;

    let key = unique_key("cycle");
    let job = password_reset_job(&key);

    // Fresh insert wins the claim.
    let now = Utc::now();
    assert_eq!(claim_delivery(&db, &job, now).await.unwrap(), ClaimOutcome::Claimed);

    // A concurrent fresh claim from another worker fails for retry...
    let err = claim_delivery(&db, &job, Utc::now()).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("email delivery for key \"{key}\" is pending on another worker; retrying later")
    );
    let pending_err = match &err {
        email::ClaimError::Pending(pending) => pending.clone(),
        other => panic!("expected Pending, got {other:?}"),
    };
    assert_eq!(pending_err, EmailDeliveryPendingError(key.clone()));

    // ...and confirms with sent_at, fenced on our claim stamp.
    mark_sent(&db, &key, now, Utc::now()).await.unwrap();
    assert!(sent_at_of(&db, &key).await.unwrap().is_some());

    // Re-delivery of the same key is an idempotent skip.
    assert_eq!(claim_delivery(&db, &job, Utc::now()).await.unwrap(), ClaimOutcome::AlreadySent);
    cleanup(&db).await;
}

#[tokio::test]
async fn failed_send_rolls_back_so_a_retry_reclaims_immediately() {
    let Some(db) = migrate_or_skip().await else { return };
    cleanup(&db).await;

    let key = unique_key("rollback");
    let job = password_reset_job(&key);
    let stamp = Utc::now();
    claim_delivery(&db, &job, stamp).await.unwrap();

    // Fenced rollback while still ours and unconfirmed.
    assert!(rollback_claim(&db, &key, stamp).await.unwrap());
    assert!(sent_at_of(&db, &key).await.is_none());

    // The immediate retry re-claims without waiting out the takeover window.
    assert_eq!(claim_delivery(&db, &job, Utc::now()).await.unwrap(), ClaimOutcome::Claimed);

    // A slow loser (stale stamp) cannot delete the takeover's live claim.
    assert!(!rollback_claim(&db, &key, stamp).await.unwrap());
    cleanup(&db).await;
}

#[tokio::test]
async fn takes_over_abandoned_unconfirmed_claims_past_the_threshold() {
    let Some(db) = migrate_or_skip().await else { return };
    cleanup(&db).await;

    let key = unique_key("takeover");
    let job = password_reset_job(&key);
    let dead_worker_stamp = Utc::now();
    claim_delivery(&db, &job, dead_worker_stamp).await.unwrap();
    backdate_claim(&db, &key, email::CLAIM_TAKEOVER_AFTER_SECS + 60).await;

    // The stale unconfirmed claim is stolen by another worker...
    let takeover_stamp = Utc::now();
    assert_eq!(claim_delivery(&db, &job, takeover_stamp).await.unwrap(), ClaimOutcome::Claimed);
    // ...with the claim stamp refreshed to the takeover time.
    let updated_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT updated_at FROM email_deliveries WHERE delivery_key = $1")
            .bind(&key)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(
        (updated_at - takeover_stamp).num_milliseconds().abs() < 5_000,
        "claim stamp refreshed to takeover time"
    );

    // A confirmed-sent row is never taken over even when ancient.
    mark_sent(&db, &key, takeover_stamp, Utc::now()).await.unwrap();
    backdate_claim(&db, &key, email::CLAIM_TAKEOVER_AFTER_SECS * 10).await;
    assert_eq!(claim_delivery(&db, &job, Utc::now()).await.unwrap(), ClaimOutcome::AlreadySent);
    cleanup(&db).await;
}

#[tokio::test]
async fn claims_persist_the_job_identity_columns() {
    let Some(db) = migrate_or_skip().await else { return };
    cleanup(&db).await;

    let oidc = email::parse_email_job(&serde_json::json!({
        "template": "oidc_link",
        "to": "bob@example.test",
        "linkUrl": "https://hoot.example.test/api/auth/oidc/link/confirm?token=abc",
        "providerName": "Example IdP",
        "expiresAt": "2026-06-01T12:00:00.000Z",
        "deliveryKey": unique_key("columns"),
    }))
    .unwrap();
    claim_delivery(&db, &oidc, Utc::now()).await.unwrap();

    let row: (String, String, String) = sqlx::query_as(
        "SELECT template, recipient, delivery_key FROM email_deliveries WHERE delivery_key = $1",
    )
    .bind(oidc.delivery_key())
    .fetch_one(db.pool())
    .await
    .unwrap();
    assert_eq!(
        row,
        ("oidc_link".to_owned(), "bob@example.test".to_owned(), oidc.delivery_key().to_owned())
    );
    cleanup(&db).await;
}
