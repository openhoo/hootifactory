//! Retry/backoff and reclaim scheduling — pure, DB-free logic.

use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::model::JOB_STATE_ACTIVE;

/// Default attempts budget (contract §4.6: `max_attempts int dflt 5`).
pub const MAX_ATTEMPTS_DEFAULT: i32 = 5;
/// Exponential backoff base (contract: "base 3s").
pub const BACKOFF_BASE_SECS: u64 = 3;
/// Exponential backoff cap (contract: "cap 60s"; scan-worker parity ≤60s).
pub const BACKOFF_CAP_SECS: u64 = 60;

/// Claim-takeover threshold: a job whose `started_at` is older than this is
/// considered abandoned and becomes claimable again. 15 minutes mirrors the
/// pg-boss expiration the mail-worker relies on ("after 15 minutes the
/// original claimant is certainly dead and the claim is safe to steal").
pub const LOCK_TIMEOUT_SECS: f64 = 900.0;

/// Delay before retry attempt N+1 after the Nth failure.
///
/// Schedule: 3s, 6s, 12s, 24s, … capped at 60s. `attempts` is the number of
/// executions already performed (≥ 1 when a job just failed); values < 1 are
/// treated as 1 (SQL-side GREATEST guard parity).
pub fn backoff_delay(attempts: i32) -> Duration {
    let n = std::cmp::max(attempts - 1, 0) as u32;
    let secs = BACKOFF_BASE_SECS.checked_shl(n).unwrap_or(BACKOFF_CAP_SECS).min(BACKOFF_CAP_SECS);
    Duration::from_secs(secs)
}

/// Whether an active row is eligible for reclaim by another worker
/// (mirror of the SQL visibility predicate
/// `state = 'active' AND started_at <= now() - LOCK_TIMEOUT`).
pub fn is_reclaimable(state: &str, started_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match (state, started_at) {
        (JOB_STATE_ACTIVE, Some(started)) => {
            // Integer-millisecond comparison: exact LOCK_TIMEOUT_SECS threshold
            // without constructing a chrono Duration (no from_secs_f64 here).
            let lock_timeout_ms = (LOCK_TIMEOUT_SECS * 1000.0) as i64;
            (now - started).num_milliseconds() >= lock_timeout_ms
        }
        _ => false,
    }
}

/// Completed rows older than this are deleted by the maintenance sweep
/// (retention 24h).
pub fn retention_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - chrono::Duration::hours(24)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn backoff_schedule_is_exponential_with_cap() {
        let expected: Vec<(i32, u64)> = vec![
            (1, 3),
            (2, 6),
            (3, 12),
            (4, 24),
            (5, 48),
            (6, 60), // capped from here on
            (7, 60),
            (50, 60),
        ];
        for (attempts, secs) in expected {
            assert_eq!(backoff_delay(attempts), Duration::from_secs(secs), "attempts={attempts}");
        }
    }

    #[test]
    fn backoff_guards_sub_one_attempts() {
        // SQL side uses GREATEST(attempts-1, 0); mirror that here.
        assert_eq!(backoff_delay(0), Duration::from_secs(BACKOFF_BASE_SECS));
        assert_eq!(backoff_delay(-5), Duration::from_secs(BACKOFF_BASE_SECS));
    }

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).single().expect("ts")
    }

    #[test]
    fn fresh_claim_is_not_reclaimable() {
        assert!(!is_reclaimable("active", Some(at(0)), at(LOCK_TIMEOUT_SECS as i64 - 1)));
    }

    #[test]
    fn stale_claim_becomes_reclaimable_at_exact_threshold() {
        assert!(is_reclaimable("active", Some(at(0)), at(LOCK_TIMEOUT_SECS as i64)));
    }

    #[test]
    fn non_active_or_unstarted_rows_are_never_reclaimable() {
        assert!(!is_reclaimable("active", None, at(10_000)));
        assert!(!is_reclaimable("created", Some(at(0)), at(100_000)));
        assert!(!is_reclaimable("completed", Some(at(0)), at(100_000)));
        assert!(!is_reclaimable("failed", Some(at(0)), at(100_000)));
    }

    #[test]
    fn retention_cutoff_is_exactly_24h_back() {
        assert_eq!(retention_cutoff(at(100)), at(100 - 24 * 3600));
    }
}
