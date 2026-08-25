//! Postgres-backed durable job queue (pg-boss replacement, contract §4.6).
//!
//! Only durable queue today: [`EMAIL_SEND`] ("email.send"), consumed by the
//! mail-worker. Rule of thumb carried over from the TS package: this queue
//! carries fire-and-forget delivery jobs only — work that must stay
//! transactionally consistent with registry writes runs through DB-backed
//! outbox/maintenance loops instead.

pub mod backoff;
pub mod error;
pub mod migration;
pub mod model;
mod queue;

use std::time::Duration;

pub use crate::backoff::{
    BACKOFF_BASE_SECS, BACKOFF_CAP_SECS, LOCK_TIMEOUT_SECS, MAX_ATTEMPTS_DEFAULT, backoff_delay,
    is_reclaimable, retention_cutoff,
};
pub use crate::error::{QueueError, Result};
pub use crate::model::{EMAIL_SEND, Job};
pub use crate::queue::{POLL_INTERVAL, Queue};

/// Retention window for completed jobs (24h).
pub const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

#[cfg(test)]
mod tests {
    use super::*;

    // Parity: packages/queue/src/index.test.ts "queue contracts" — the queue
    // name table stays exactly { emailSend: "email.send" }; retention is 24h.
    #[test]
    fn well_known_queue_names_and_retention_are_stable() {
        assert_eq!(EMAIL_SEND, "email.send");
        let now = chrono::Utc::now();
        assert_eq!(RETENTION, Duration::from_secs(86_400));
        assert_eq!(retention_cutoff(now), now - chrono::Duration::hours(24));
    }
}
