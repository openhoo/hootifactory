//! Durable idempotency claims for queued email sends against
//! `email_deliveries`.
//!
//! Port of `apps/mail-worker/src/send-email-once.ts`:
//! - claim = INSERT with an explicit claim stamp (`updated_at`), or takeover of
//!   an existing unconfirmed (`sent_at IS NULL`) stale claim via conditional
//!   `ON CONFLICT … DO UPDATE … WHERE`; exactly one worker can win a key per
//!   takeover window;
//! - losing the claim means either already-sent (idempotent skip) or another
//!   worker mid-send ([`ClaimError::Pending`] so the queue retries later);
//! - on send failure the claim can be rolled back while still ours and
//!   unconfirmed, so an immediate retry re-claims without waiting out the
//!   takeover threshold;
//! - confirmation sets `sent_at` fenced on the claim stamp.
//!
//! SQL strings are constants so construction is unit-testable without a
//! database; the live semantics are covered by `tests/db_claim.rs`.

use chrono::{DateTime, Duration, Utc};
use db::Db;
use uuid::Uuid;

use crate::model::EmailJob;

/// How long an unconfirmed claim may sit before another worker may take it
/// over (TS `CLAIM_TAKEOVER_AFTER_MS` = 15 minutes). Must exceed every way a
/// live worker can still be mid-send: the pooled transport gives up after at
/// most ~10 minutes and pg-boss-equivalent job expiration is 15 minutes — so
/// after this threshold the original claimant is certainly dead. Enqueue retry
/// budgets must stretch past it or a crashed claim's email is lost.
pub const CLAIM_TAKEOVER_AFTER_SECS: i64 = 15 * 60;

/// Atomic insert-or-takeover of the delivery claim.
///
/// `$1` delivery_key, `$2` template, `$3` recipient, `$4` now (claim stamp),
/// `$5` stale-before. The conflict arm refreshes the claim stamp only while
/// the existing row is unconfirmed and stale; otherwise no row returns and the
/// caller must distinguish already-sent from pending.
pub const CLAIM_SQL: &str = r#"
INSERT INTO email_deliveries (delivery_key, template, recipient, updated_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (delivery_key) DO UPDATE
    SET updated_at = EXCLUDED.updated_at
  WHERE email_deliveries.sent_at IS NULL
    AND email_deliveries.updated_at < $5
RETURNING id"#;

/// Post-loss lookup distinguishing already-sent from pending/in-flight.
/// `$1` delivery_key.
pub const SENT_LOOKUP_SQL: &str = "SELECT sent_at FROM email_deliveries WHERE delivery_key = $1";

/// Roll back our own unconfirmed claim after a failed send. Fenced on the
/// claim stamp so a slow loser cannot delete a takeover's live claim.
/// `$1` delivery_key, `$2` claim stamp.
pub const ROLLBACK_CLAIM_SQL: &str = r#"DELETE FROM email_deliveries
 WHERE delivery_key = $1
   AND updated_at = $2
   AND sent_at IS NULL"#;

/// Confirm the send. Fenced on the claim stamp for the same reason.
/// `$1` delivery_key, `$2` claim stamp, `$3` now.
pub const MARK_SENT_SQL: &str = r#"
UPDATE email_deliveries
   SET sent_at = $3
 WHERE delivery_key = $1
   AND updated_at = $2"#;

/// Claims older than this are takeover-able (mirror of the SQL predicate).
#[must_use]
pub fn stale_before(now: DateTime<Utc>) -> DateTime<Utc> {
    now - Duration::seconds(CLAIM_TAKEOVER_AFTER_SECS)
}

/// Whether a row is eligible for takeover by another worker: still unconfirmed
/// and its claim stamp older than the takeover threshold (mirror of the SQL).
#[must_use]
pub fn is_reclaimable(
    sent_at: Option<DateTime<Utc>>,
    claim_stamp: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    sent_at.is_none() && claim_stamp < stale_before(now)
}

/// Outcome of attempting to claim a delivery key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// We own the claim; `updated_at` was stamped with our claim time.
    Claimed,
    /// Already confirmed sent — idempotent no-op skip.
    AlreadySent,
}

/// Thrown (as [`ClaimError::Pending`]) when another worker holds a fresh
/// unconfirmed claim on this delivery key. The job must fail (not complete) so
/// the queue re-delivers it later: if the claimant confirms meanwhile the
/// retry is a no-op, and if it crashed the retry takes the claim over once
/// stale. Message parity with TS `EmailDeliveryPendingError`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("email delivery for key \"{0}\" is pending on another worker; retrying later")]
pub struct EmailDeliveryPendingError(pub String);

#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Pending(#[from] EmailDeliveryPendingError),
}

/// Atomically claim `delivery_key`: insert a fresh claim, or take over an
/// existing one that is unconfirmed and stale. Returns
/// [`ClaimOutcome::AlreadySent`] when the key was already confirmed sent and
/// [`ClaimError::Pending`] when held elsewhere (fresh in-flight claim, or the
/// row vanished under us because a concurrent claimant rolled back).
pub async fn claim_delivery(
    db: &Db,
    job: &EmailJob,
    now: DateTime<Utc>,
) -> Result<ClaimOutcome, ClaimError> {
    let claimed: Option<Uuid> = sqlx::query_scalar(CLAIM_SQL)
        .bind(job.delivery_key())
        .bind(job.template())
        .bind(job.to())
        .bind(now)
        .bind(stale_before(now))
        .fetch_optional(db.pool())
        .await?;
    if claimed.is_some() {
        return Ok(ClaimOutcome::Claimed);
    }
    let sent_at: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(SENT_LOOKUP_SQL)
        .bind(job.delivery_key())
        .fetch_optional(db.pool())
        .await?;
    match sent_at.flatten() {
        Some(_) => Ok(ClaimOutcome::AlreadySent),
        // Unconfirmed-but-fresh claim, or the row vanished under us: fail the
        // job and let the retry sort it out — completing here would lose the
        // email if the claimant crashed.
        None => Err(EmailDeliveryPendingError(job.delivery_key().to_owned()).into()),
    }
}

/// Roll back our own still-unconfirmed claim after a failed send. Returns
/// whether we actually deleted a row (`false` when a takeover replaced our
/// claim or the send was confirmed concurrently).
pub async fn rollback_claim(
    db: &Db,
    delivery_key: &str,
    claim_stamp: DateTime<Utc>,
) -> Result<bool, ClaimError> {
    let result = sqlx::query(ROLLBACK_CLAIM_SQL)
        .bind(delivery_key)
        .bind(claim_stamp)
        .execute(db.pool())
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Confirm the send by setting `sent_at`, fenced on our claim stamp.
pub async fn mark_sent(
    db: &Db,
    delivery_key: &str,
    claim_stamp: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), ClaimError> {
    sqlx::query(MARK_SENT_SQL)
        .bind(delivery_key)
        .bind(claim_stamp)
        .bind(now)
        .execute(db.pool())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + Duration::seconds(secs)
    }

    #[test]
    fn takeover_threshold_is_fifteen_minutes() {
        assert_eq!(CLAIM_TAKEOVER_AFTER_SECS, 15 * 60);
        assert_eq!(stale_before(at(0)), at(0) - Duration::seconds(900));
    }

    #[test]
    fn reclaim_predicate_mirrors_the_sql_where_clause() {
        let now = at(1000);
        let fresh = at(990);
        let stale = at(10);
        // Unconfirmed + stale -> takeover-able.
        assert!(is_reclaimable(None, stale, now));
        // Unconfirmed but fresh -> still owned.
        assert!(!is_reclaimable(None, fresh, now));
        // Confirmed sent is never reclaimable regardless of age.
        assert!(!is_reclaimable(Some(stale), stale, now));
        // Boundary: strictly older than the threshold (SQL `<`).
        let boundary = stale_before(now);
        assert!(!is_reclaimable(None, boundary, now));
        assert!(is_reclaimable(None, boundary - Duration::milliseconds(1), now));
    }

    #[test]
    fn pending_error_message_matches_ts_parity() {
        let err = EmailDeliveryPendingError("dk-1".to_owned());
        assert_eq!(
            err.to_string(),
            "email delivery for key \"dk-1\" is pending on another worker; retrying later"
        );
    }

    #[test]
    fn claim_sql_is_the_conditional_insert_or_takeover_upsert() {
        assert!(CLAIM_SQL.contains("INSERT INTO email_deliveries"), "{CLAIM_SQL}");
        assert!(CLAIM_SQL.contains("(delivery_key, template, recipient, updated_at)"));
        assert!(CLAIM_SQL.contains("ON CONFLICT (delivery_key) DO UPDATE"));
        // Takeover arm restricted to unconfirmed + stale claims.
        assert!(CLAIM_SQL.contains("WHERE email_deliveries.sent_at IS NULL"));
        assert!(CLAIM_SQL.contains("email_deliveries.updated_at < $5"));
        // Win detection rides on RETURNING.
        assert!(CLAIM_SQL.contains("RETURNING id"));
        // The refreshed stamp is the inserted claim stamp ($4 == EXCLUDED).
        assert!(CLAIM_SQL.contains("SET updated_at = EXCLUDED.updated_at"));
    }

    #[test]
    fn auxiliary_sql_stays_fenced_on_claim_stamp_and_confirmation_state() {
        assert!(SENT_LOOKUP_SQL.contains("SELECT sent_at"));
        assert!(SENT_LOOKUP_SQL.contains("WHERE delivery_key = $1"));

        assert!(ROLLBACK_CLAIM_SQL.starts_with("DELETE FROM email_deliveries"));
        assert!(ROLLBACK_CLAIM_SQL.contains("AND updated_at = $2"));
        assert!(ROLLBACK_CLAIM_SQL.contains("AND sent_at IS NULL"));

        assert!(MARK_SENT_SQL.contains("SET sent_at = $3"));
        assert!(MARK_SENT_SQL.contains("WHERE delivery_key = $1"));
        assert!(MARK_SENT_SQL.contains("AND updated_at = $2"));
    }
}
