//! Integration tests for the mail-worker handler against a real Postgres:
//! the full queue → claim → send → confirm round trip, plus the claim-ledger
//! SQL semantics (fresh claim vs already-sent vs pending) that the unit
//! suite's mocks cannot verify.
//!
//! SKIPS SILENTLY when `DATABASE_URL` is unset. When set, the database must be
//! one migrations can own. `sendEmail` is stubbed via a disabled mailer
//! (`EMAIL_ENABLED=false` no-op success), mirroring the TS integration suite.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use config::DatabaseConfig;
use db::Db;
use email::Mailer;
use queue::{EMAIL_SEND, Job, Queue};
use uuid::Uuid;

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

async fn migrate_or_skip() -> Option<Db> {
    let cfg = database_config()?;
    let db = match Db::connect(&cfg).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!("skipping: cannot connect to DATABASE_URL: {err}");
            return None;
        }
    };
    db.run_migrations().await.expect("baseline migrations");
    Some(db)
}

/// Disabled mailer = `EMAIL_ENABLED=false` no-op success sender.
fn disabled_mailer() -> Mailer {
    Mailer::new(config::EmailConfig {
        enabled: false,
        from: "Hootifactory <no-reply@hoot.example.test>".to_owned(),
        smtp_host: None,
        smtp_port: 1025,
        smtp_secure: false,
        smtp_require_tls: false,
        smtp_user: None,
        smtp_password: None,
    })
}

fn worker_for(db: &Db) -> Arc<mail_worker::MailWorker<mail_worker::PgDeliveryLedger, Mailer>> {
    Arc::new(mail_worker::MailWorker::new(
        Arc::new(mail_worker::SystemClock),
        Arc::new(mail_worker::PgDeliveryLedger::new(db.clone())),
        Arc::new(disabled_mailer()),
    ))
}

fn unique_key(label: &str) -> String {
    let nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("it-mail-worker-{label}-{nanos}")
}

fn password_reset_payload(delivery_key: &str, with_telemetry: bool) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "template": "password_reset",
        "to": "alice@example.test",
        "resetUrl": "https://hoot.example.test/reset-password?token=abc",
        "expiresAt": "2026-06-01T12:00:00.000Z",
        "deliveryKey": delivery_key,
    });
    if with_telemetry {
        // Producer-stamped context carrier (db-crate wire shape).
        payload["telemetry"] = serde_json::json!({
            "request_id": "req-it",
            "correlation_id": "corr-it",
        });
    }
    payload
}

async fn cleanup(db: &Db, keys: &[&str]) {
    for key in keys {
        sqlx::query("DELETE FROM email_deliveries WHERE delivery_key = $1")
            .bind(key)
            .execute(db.pool())
            .await
            .expect("cleanup delivery");
        sqlx::query("DELETE FROM queue_jobs WHERE name = $1 AND payload->>'deliveryKey' = $2")
            .bind(EMAIL_SEND)
            .bind(key)
            .execute(db.pool())
            .await
            .expect("cleanup job");
    }
}

async fn sent_at_of(db: &Db, key: &str) -> Option<Option<chrono::DateTime<chrono::Utc>>> {
    sqlx::query_scalar("SELECT sent_at FROM email_deliveries WHERE delivery_key = $1")
        .bind(key)
        .fetch_optional(db.pool())
        .await
        .expect("sent lookup")
}

#[tokio::test]
async fn handler_round_trip_claims_sends_and_confirms_once() {
    let Some(db) = migrate_or_skip().await else { return };
    let worker = worker_for(&db);
    let key = unique_key("roundtrip");

    // First delivery: claim → no-op send → mark_sent.
    mail_worker::handle_job(
        worker.as_ref(),
        Job {
            id: Uuid::new_v4(),
            name: EMAIL_SEND.to_owned(),
            payload: password_reset_payload(&key, true),
        },
    )
    .await
    .expect("first delivery");
    assert!(sent_at_of(&db, &key).await.unwrap().is_some(), "claim must be confirmed");

    // Re-delivered sibling: AlreadySent → idempotent ack success, still one row.
    mail_worker::handle_job(
        worker.as_ref(),
        Job {
            id: Uuid::new_v4(),
            name: EMAIL_SEND.to_owned(),
            payload: password_reset_payload(&key, false),
        },
    )
    .await
    .expect("re-delivery skip");
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM email_deliveries WHERE delivery_key = $1")
            .bind(&key)
            .fetch_one(db.pool())
            .await
            .expect("count");
    assert_eq!(rows, 1);

    // A fresh unconfirmed claim held elsewhere must fail the job for retry.
    let pending_key = unique_key("pending");
    sqlx::query(
        "INSERT INTO email_deliveries (delivery_key, template, recipient, updated_at)
         VALUES ($1, 'password_reset', 'bob@example.test', now())",
    )
    .bind(&pending_key)
    .execute(db.pool())
    .await
    .expect("insert live claim");
    let err = mail_worker::handle_job(
        worker.as_ref(),
        Job {
            id: Uuid::new_v4(),
            name: EMAIL_SEND.to_owned(),
            payload: password_reset_payload(&pending_key, false),
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("is pending on another worker"), "unexpected error: {err}");
    assert!(sent_at_of(&db, &pending_key).await.unwrap().is_none());

    cleanup(&db, &[&key, &pending_key]).await;
}

#[tokio::test]
async fn malformed_payload_fails_readably_without_touching_the_ledger() {
    let Some(db) = migrate_or_skip().await else { return };
    let worker = worker_for(&db);

    let err = mail_worker::handle_job(
        worker.as_ref(),
        Job {
            id: Uuid::new_v4(),
            name: EMAIL_SEND.to_owned(),
            payload: serde_json::json!({"nope": true}),
        },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("invalid email job payload"), "got {err}");
}

#[tokio::test]
async fn queue_loop_completes_enqueued_email_jobs_end_to_end() {
    let Some(db) = migrate_or_skip().await else { return };

    let queue = Queue::new(db.clone()).await.expect("queue init");
    let key = unique_key("loop");
    let job_id = queue
        .enqueue(EMAIL_SEND, &password_reset_payload(&key, false), None)
        .await
        .expect("enqueue");

    let worker = worker_for(&db);
    let loop_task = tokio::spawn(mail_worker::run(
        queue.clone(),
        Arc::clone(&worker),
        mail_worker::MailWorkerConfig { batch_size: 4, poll_interval_seconds: 0.5 },
    ));

    // Poll until the job completes (or fail loudly after the deadline).
    let deadline = Instant::now() + Duration::from_secs(15);
    let state = loop {
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM queue_jobs WHERE id = $1")
                .bind(job_id)
                .fetch_optional(db.pool())
                .await
                .expect("job state query");
        if matches!(state.as_deref(), Some("completed") | Some("failed")) {
            break state.unwrap();
        }
        assert!(Instant::now() < deadline, "queue loop never completed the job");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(state, "completed");

    // The consumer confirmed the delivery through the claim ledger.
    assert!(sent_at_of(&db, &key).await.unwrap().is_some());

    queue.stop().await;
    loop_task.await.expect("join worker loop").expect("worker result");
    cleanup(&db, &[&key]).await;
}
