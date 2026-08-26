//! Idempotent single delivery of an [`EmailJob`] — port of
//! `apps/mail-worker/src/send-email-once.ts`.
//!
//! At-least-once with claim takeover in the crash edge (the deterministic
//! Message-ID lets receivers dedup):
//!
//! 1. Claim the key (insert, or steal a stale unconfirmed claim — the SQL
//!    lives in `email::claim`). Losing the claim means either the email was
//!    already sent (`sent_at` set → skip as a no-op, which is how re-delivered
//!    batch siblings stay idempotent) or another worker is mid-send
//!    ([`MailJobError::Pending`] so the retry comes back later — a claim must
//!    never silently swallow a job, or a claimant crash would lose the email).
//! 2. Send over SMTP ([`EmailSender`]; no-op while `EMAIL_ENABLED=false`).
//! 3. Confirm by setting `sent_at`. A crash between 2 and 3 leaves the claim
//!    unconfirmed, so it becomes takeover-able instead of permanently
//!    suppressing the retry.
//!
//! On send failure the claim is rolled back (only while still ours and
//! unconfirmed — the claim-stamp guard keeps a slow loser from deleting a
//! takeover's live claim) so an immediate retry can re-claim without waiting
//! out the takeover threshold.
//!
//! The [`DeliveryLedger`] / [`EmailSender`] / [`Clock`] seams mirror the TS
//! test boundary (module stubs): unit tests drive the decision logic with
//! in-memory mocks; the real claim SQL is exercised by integration tests.

use chrono::{DateTime, Utc};
use db::Db;
use email::{ClaimError, ClaimOutcome, EmailJob, Mailer, SmtpError};

/// Clock seam so the claim state machine is testable with a mocked clock.
pub trait Clock: Send + Sync {
    /// Current time.
    fn now(&self) -> DateTime<Utc>;
}

/// Wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Claim-ledger seam over `email_deliveries`. The futures are pinned `Send`
/// so the queue's spawned per-job tasks can hold them.
pub trait DeliveryLedger: Send + Sync {
    /// Atomically claim the job's delivery key at `now`.
    fn claim(
        &self,
        job: &EmailJob,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<ClaimOutcome, ClaimError>> + Send;
    /// Roll back our own still-unconfirmed claim after a failed send.
    fn rollback(
        &self,
        delivery_key: &str,
        claim_stamp: DateTime<Utc>,
    ) -> impl Future<Output = Result<bool, ClaimError>> + Send;
    /// Confirm the send, fenced on our claim stamp.
    fn mark_sent(
        &self,
        delivery_key: &str,
        claim_stamp: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<(), ClaimError>> + Send;
}

/// Postgres-backed ledger delegating to the email crate's claim SQL port.
#[derive(Debug, Clone)]
pub struct PgDeliveryLedger(Db);

impl PgDeliveryLedger {
    #[must_use]
    pub fn new(db: Db) -> Self {
        Self(db)
    }
}

impl DeliveryLedger for PgDeliveryLedger {
    async fn claim(&self, job: &EmailJob, now: DateTime<Utc>) -> Result<ClaimOutcome, ClaimError> {
        email::claim_delivery(&self.0, job, now).await
    }

    async fn rollback(
        &self,
        delivery_key: &str,
        claim_stamp: DateTime<Utc>,
    ) -> Result<bool, ClaimError> {
        email::rollback_claim(&self.0, delivery_key, claim_stamp).await
    }

    async fn mark_sent(
        &self,
        delivery_key: &str,
        claim_stamp: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), ClaimError> {
        email::mark_sent(&self.0, delivery_key, claim_stamp, now).await
    }
}

/// Sender seam (TS `sendEmail`). [`Mailer`] implements it; the disabled no-op
/// (`EMAIL_ENABLED=false`) lives inside the mailer, so claims are still taken
/// and confirmed when sending is disabled — matching the TS flow where
/// `sendEmailOnce` resolves through the disabled transporter unchanged. The
/// future is pinned `Send` so the queue's spawned per-job tasks can hold it.
pub trait EmailSender: Send + Sync {
    /// Render and deliver the job.
    fn send(&self, job: &EmailJob) -> impl Future<Output = Result<(), SmtpError>> + Send;
}

impl EmailSender for Mailer {
    async fn send(&self, job: &EmailJob) -> Result<(), SmtpError> {
        Mailer::send_email(self, job).await
    }
}

/// Errors surfacing from [`send_email_once`].
///
/// Retry classification (TS parity: every thrown error fails its pg-boss job,
/// which retries under `max_attempts` with exponential backoff):
///
/// - [`MailJobError::Pending`] — retried later; harmless if the claimant
///   confirmed meanwhile, takeover-able once its claim goes stale;
/// - [`MailJobError::Smtp`] / [`MailJobError::Claim`] — retried after backoff
///   (the failed send's claim was rolled back first);
/// - [`MailJobError::InvalidJob`] — retried too (the payload cannot heal), but
///   the readable message lands in the job's recorded output either way.
#[derive(Debug, thiserror::Error)]
pub enum MailJobError {
    /// Dequeued payload failed validation at the dequeue boundary (issue #308).
    #[error(transparent)]
    InvalidJob(#[from] email::InvalidEmailJobError),
    /// Another worker holds a fresh unconfirmed claim on this delivery key.
    #[error(transparent)]
    Pending(#[from] email::EmailDeliveryPendingError),
    /// Claim-ledger database failure (pending outcomes flatten to [`MailJobError::Pending`]).
    #[error(transparent)]
    Claim(ClaimError),
    /// SMTP delivery failure after a won claim (claim rolled back first).
    #[error(transparent)]
    Smtp(#[from] SmtpError),
}

// A pending ledger outcome IS a pending delivery (TS throws
// EmailDeliveryPendingError straight through), so only genuine database
// failures land in the Claim variant.
impl From<ClaimError> for MailJobError {
    fn from(err: ClaimError) -> Self {
        match err {
            ClaimError::Pending(pending) => Self::Pending(pending),
            other => Self::Claim(other),
        }
    }
}

/// Send `job` exactly once per delivery key. See the module docs for the
/// claim → send → confirm contract.
pub async fn send_email_once<L, S>(
    clock: &dyn Clock,
    ledger: &L,
    sender: &S,
    job: &EmailJob,
) -> Result<(), MailJobError>
where
    L: DeliveryLedger,
    S: EmailSender,
{
    let claim_stamp = clock.now();
    match ledger.claim(job, claim_stamp).await? {
        // Already confirmed sent: idempotent no-op skip.
        ClaimOutcome::AlreadySent => {
            tracing::info!(
                delivery_key = job.delivery_key(),
                template = job.template(),
                "email delivery skipped because delivery key was already sent"
            );
            return Ok(());
        }
        ClaimOutcome::Claimed => {}
    }
    if let Err(err) = sender.send(job).await {
        // Fenced on the stamp so a slow loser cannot delete a takeover's live
        // claim; a cleanup failure never masks the original send error.
        if let Err(cleanup_err) = ledger.rollback(job.delivery_key(), claim_stamp).await {
            tracing::error!(
                delivery_key = job.delivery_key(),
                template = job.template(),
                error = %cleanup_err,
                "failed to roll back email delivery claim after send failure"
            );
        }
        return Err(err.into());
    }
    ledger.mark_sent(job.delivery_key(), claim_stamp, clock.now()).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod testing {
    //! In-memory seam mocks shared by this crate's unit tests.

    use std::sync::Arc;

    use chrono::{DateTime, Duration, Utc};
    use email::{ClaimOutcome, EmailJob};
    use parking_lot::Mutex;

    use super::{Clock, DeliveryLedger, EmailSender};

    /// A pending error keyed like production errors (any non-empty key works).
    pub(crate) fn pending_error(key: &str) -> email::ClaimError {
        email::EmailDeliveryPendingError(key.to_owned()).into()
    }

    /// Mocked clock: starts at a fixed instant; tests advance it explicitly.
    #[derive(Debug, Clone)]
    pub(crate) struct MockClock(Arc<Mutex<DateTime<Utc>>>);

    impl MockClock {
        pub(crate) fn new() -> Self {
            Self(Arc::new(Mutex::new(Utc::now())))
        }

        pub(crate) fn advance_secs(&self, secs: i64) {
            *self.0.lock() += Duration::seconds(secs);
        }

        pub(crate) fn reading(&self) -> DateTime<Utc> {
            *self.0.lock()
        }
    }

    impl Clock for MockClock {
        fn now(&self) -> DateTime<Utc> {
            self.reading()
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct RecordedClaim {
        pub(crate) delivery_key: String,
        pub(crate) template: &'static str,
        pub(crate) recipient: String,
        pub(crate) stamp: DateTime<Utc>,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct RecordedRollback {
        pub(crate) delivery_key: String,
        pub(crate) stamp: DateTime<Utc>,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct RecordedMark {
        pub(crate) delivery_key: String,
        pub(crate) stamp: DateTime<Utc>,
        pub(crate) sent_at: DateTime<Utc>,
    }

    /// Ledger mock: each `claim` call pops the next planned outcome (default:
    /// pending), and every operation is recorded for assertions.
    #[derive(Debug, Default)]
    pub(crate) struct MockLedger {
        plan: Mutex<Vec<Result<ClaimOutcome, email::ClaimError>>>,
        rollback_error: Mutex<Option<email::ClaimError>>,
        pub(crate) claims: Mutex<Vec<RecordedClaim>>,
        pub(crate) rollbacks: Mutex<Vec<RecordedRollback>>,
        pub(crate) marks: Mutex<Vec<RecordedMark>>,
    }

    impl MockLedger {
        pub(crate) fn claim_wins() -> Self {
            Self::with_claims(vec![Ok(ClaimOutcome::Claimed)])
        }

        pub(crate) fn already_sent() -> Self {
            Self::with_claims(vec![Ok(ClaimOutcome::AlreadySent)])
        }

        pub(crate) fn pending() -> Self {
            Self::default()
        }

        pub(crate) fn with_claims(plan: Vec<Result<ClaimOutcome, email::ClaimError>>) -> Self {
            Self { plan: Mutex::new(plan), ..Self::default() }
        }

        pub(crate) fn fail_rollback(&self) {
            // Any error exercises the "cleanup failed" branch; Pending keeps
            // construction trivial (no sqlx::Error fixtures needed).
            *self.rollback_error.lock() = Some(pending_error("rollback-cleanup-failed"));
        }
    }

    impl DeliveryLedger for MockLedger {
        async fn claim(
            &self,
            job: &EmailJob,
            now: DateTime<Utc>,
        ) -> Result<ClaimOutcome, email::ClaimError> {
            self.claims.lock().push(RecordedClaim {
                delivery_key: job.delivery_key().to_owned(),
                template: job.template(),
                recipient: job.to().to_owned(),
                stamp: now,
            });
            let next = self.plan.lock().pop();
            match next {
                Some(outcome) => outcome,
                None => Err(pending_error(job.delivery_key())),
            }
        }

        async fn rollback(
            &self,
            delivery_key: &str,
            claim_stamp: DateTime<Utc>,
        ) -> Result<bool, email::ClaimError> {
            self.rollbacks.lock().push(RecordedRollback {
                delivery_key: delivery_key.to_owned(),
                stamp: claim_stamp,
            });
            match self.rollback_error.lock().take() {
                Some(err) => Err(err),
                None => Ok(true),
            }
        }

        async fn mark_sent(
            &self,
            delivery_key: &str,
            claim_stamp: DateTime<Utc>,
            now: DateTime<Utc>,
        ) -> Result<(), email::ClaimError> {
            self.marks.lock().push(RecordedMark {
                delivery_key: delivery_key.to_owned(),
                stamp: claim_stamp,
                sent_at: now,
            });
            Ok(())
        }
    }

    /// Sender mock mirroring the TS capture: records sent jobs and optionally
    /// throws ("smtp down") or advances a mocked clock (simulating time
    /// passing during delivery).
    #[derive(Debug, Default)]
    pub(crate) struct MockSender {
        should_fail: bool,
        advance_on_send: Option<MockClock>,
        pub(crate) sent: Mutex<Vec<EmailJob>>,
    }

    impl MockSender {
        pub(crate) fn failing() -> Self {
            Self { should_fail: true, ..Self::default() }
        }

        pub(crate) fn advancing(clock: MockClock) -> Self {
            Self { should_fail: false, advance_on_send: Some(clock), ..Self::default() }
        }

        pub(crate) fn sent_count(&self) -> usize {
            self.sent.lock().len()
        }
    }

    impl EmailSender for MockSender {
        async fn send(&self, job: &EmailJob) -> Result<(), email::SmtpError> {
            self.sent.lock().push(job.clone());
            if let Some(clock) = &self.advance_on_send {
                clock.advance_secs(5);
            }
            if self.should_fail {
                return Err(email::SmtpError::Message("smtp down".to_owned()));
            }
            Ok(())
        }
    }

    /// The canonical TS fixture job (`password_reset`, key `dk-1`).
    pub(crate) fn fixture_job() -> EmailJob {
        EmailJob::PasswordReset {
            to: "user@example.com".to_owned(),
            expires_at: "2026-01-01T00:00:00Z".to_owned(),
            delivery_key: "dk-1".to_owned(),
            reset_url: "https://example.com/reset".to_owned(),
        }
    }

    /// Shared mocked clock constructor for lib-level handler tests.
    pub(crate) fn shared_clock() -> Arc<dyn Clock> {
        Arc::new(MockClock::new())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! Port of `send-email-once.test.ts`: the decision logic around the
    //! claim ledger, exercised with in-memory mocks and a mocked clock.

    use chrono::Duration;

    use super::{MailJobError, SystemClock, send_email_once};
    use crate::once::testing::{MockClock, MockLedger, MockSender, fixture_job, pending_error};

    #[tokio::test]
    async fn wins_claim_sends_then_confirms_with_sent_at() {
        let clock = MockClock::new();
        let ledger = MockLedger::claim_wins();
        let sender = MockSender::default();

        send_email_once(&clock, &ledger, &sender, &fixture_job()).await.unwrap();

        // The claim carries the identity fields plus an explicit stamp.
        let claims = ledger.claims.lock();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].delivery_key, "dk-1");
        assert_eq!(claims[0].template, "password_reset");
        assert_eq!(claims[0].recipient, "user@example.com");
        assert_eq!(claims[0].stamp, clock.reading());
        assert_eq!(sender.sent_count(), 1);
        // The post-send confirmation marks the claim as actually delivered,
        // fenced on the claim stamp.
        let marks = ledger.marks.lock();
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].delivery_key, "dk-1");
        assert_eq!(marks[0].stamp, claims[0].stamp);
        assert!(ledger.rollbacks.lock().is_empty());
    }

    #[tokio::test]
    async fn confirm_reads_a_later_clock_time_than_the_claim() {
        let clock = MockClock::new();
        let ledger = MockLedger::claim_wins();
        // The send itself takes time: advancing the mocked clock mid-delivery
        // proves the confirmation reads a fresh timestamp.
        let sender = MockSender::advancing(clock.clone());

        send_email_once(&clock, &ledger, &sender, &fixture_job()).await.unwrap();
        let claim_stamp = ledger.claims.lock()[0].stamp;

        let marks = ledger.marks.lock();
        assert_eq!(
            marks[0].sent_at,
            claim_stamp + Duration::seconds(5),
            "sent_at must come from a fresh clock reading after the send"
        );
        assert_eq!(marks[0].stamp, claim_stamp, "confirm must stay fenced on our claim stamp");
    }

    #[tokio::test]
    async fn skips_send_when_delivery_key_already_confirmed_sent() {
        let ledger = MockLedger::already_sent();
        let sender = MockSender::default();

        send_email_once(&SystemClock, &ledger, &sender, &fixture_job()).await.unwrap();

        assert_eq!(sender.sent_count(), 0);
        assert!(ledger.marks.lock().is_empty());
        assert!(ledger.rollbacks.lock().is_empty());
    }

    #[tokio::test]
    async fn fails_for_retry_when_fresh_unconfirmed_claim_is_held() {
        let ledger = MockLedger::pending();
        let sender = MockSender::default();

        let err =
            send_email_once(&SystemClock, &ledger, &sender, &fixture_job()).await.unwrap_err();
        // Completing the job here would lose the email if the claimant
        // crashed: it must fail so the queue re-delivers it later.
        match &err {
            MailJobError::Pending(pending) => {
                assert_eq!(
                    pending.to_string(),
                    "email delivery for key \"dk-1\" is pending on another worker; \
                     retrying later"
                );
            }
            other => panic!("expected Pending error, got {other:?}"),
        }
        assert_eq!(sender.sent_count(), 0);
        assert!(ledger.rollbacks.lock().is_empty());
    }

    #[tokio::test]
    async fn fails_when_claim_row_vanished_after_lost_upsert() {
        // The plan is exhausted → Pending on both calls, mirroring both the
        // unconfirmed-fresh-claim case and the vanished-row case.
        let ledger =
            MockLedger::with_claims(vec![Err(pending_error("dk-1")), Err(pending_error("dk-1"))]);
        let sender = MockSender::default();

        let result = send_email_once(&SystemClock, &ledger, &sender, &fixture_job()).await;

        assert!(matches!(result, Err(MailJobError::Pending(_))));
        assert_eq!(sender.sent_count(), 0);
    }

    #[tokio::test]
    async fn rolls_back_claim_and_rethrows_when_send_fails() {
        let clock = MockClock::new();
        let ledger = MockLedger::claim_wins();
        let sender = MockSender::failing();

        let err = send_email_once(&clock, &ledger, &sender, &fixture_job()).await.unwrap_err();
        assert!(err.to_string().contains("smtp down"));
        // The claim row is deleted so an immediate retry can re-claim and
        // resend without waiting out the takeover threshold.
        let rollbacks = ledger.rollbacks.lock();
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].delivery_key, "dk-1");
        assert_eq!(rollbacks[0].stamp, clock.reading());
        assert!(ledger.marks.lock().is_empty());
    }

    #[tokio::test]
    async fn rollback_failure_still_surfaces_original_send_error() {
        let ledger = MockLedger::claim_wins();
        ledger.fail_rollback();
        let sender = MockSender::failing();

        let err =
            send_email_once(&SystemClock, &ledger, &sender, &fixture_job()).await.unwrap_err();

        assert!(matches!(err, MailJobError::Smtp(_)), "got {err}");
        assert_eq!(ledger.rollbacks.lock().len(), 1);
    }

    #[tokio::test]
    async fn claim_ledger_errors_fail_the_job_without_sending() {
        let ledger = MockLedger::with_claims(vec![Err(pending_error("dk-1"))]);
        let sender = MockSender::default();

        let result = send_email_once(&SystemClock, &ledger, &sender, &fixture_job()).await;

        assert!(result.is_err());
        assert_eq!(sender.sent_count(), 0);
    }
}
