//! Embedded schema for the `queue_jobs` table (pg-boss replacement,
//! contract §4.6). Applied lazily by [`crate::Queue::new`] via
//! `sqlx::raw_sql` — fresh installs only, no migration chain needed.

pub const MIGRATION_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS queue_jobs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL,
    payload       jsonb       NOT NULL,
    state         text        NOT NULL DEFAULT 'created'
                  CHECK (state IN ('created', 'active', 'completed', 'failed')),
    attempts      integer     NOT NULL DEFAULT 0,
    max_attempts  integer     NOT NULL DEFAULT 5,
    run_at        timestamptz NOT NULL DEFAULT now(),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    started_at    timestamptz,
    finished_at   timestamptz,
    output        jsonb
);

CREATE INDEX IF NOT EXISTS queue_jobs_claim_idx
    ON queue_jobs (name, state, run_at);
CREATE INDEX IF NOT EXISTS queue_jobs_completed_cleanup_idx
    ON queue_jobs (state, updated_at);
"#;

/// Claim batch: due `created` rows plus abandoned `active` rows past the lock
/// timeout, locked with SKIP LOCKED so competing workers never double-claim.
/// Attempts increment on every claim, including reclaims.
pub const CLAIM_SQL: &str = r#"
WITH due AS (
    SELECT id
      FROM queue_jobs
     WHERE name = $1
       AND (
           (state = 'created' AND run_at <= now())
           OR (state = 'active' AND started_at <= now() - make_interval(secs => $2))
       )
     ORDER BY run_at
     LIMIT $3
     FOR UPDATE SKIP LOCKED
)
UPDATE queue_jobs j
   SET state      = 'active',
       attempts   = j.attempts + 1,
       started_at = now(),
       updated_at = now()
  FROM due
 WHERE j.id = due.id
RETURNING j.id, j.name, j.payload
"#;

/// Acknowledge a still-active job as completed, recording its output.
pub const COMPLETE_SQL: &str = r#"
UPDATE queue_jobs
   SET state = 'completed',
       finished_at = now(),
       updated_at = now(),
       output = $2
 WHERE id = $1 AND state = 'active'
"#;

/// Fail a still-active job: retryable with exponential backoff while attempts
/// remain (base 3s, cap 60s), terminal otherwise. Output records the failure.
pub const FAIL_SQL: &str = r#"
UPDATE queue_jobs
   SET state       = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'created' END,
       run_at      = CASE WHEN attempts >= max_attempts
                          THEN run_at
                          ELSE now() + (least(60, 3 * power(2, GREATEST(attempts - 1, 0)))
                                        * interval '1 second') END,
       finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
       output      = $2,
       updated_at  = now()
 WHERE id = $1 AND state = 'active'
 RETURNING state
"#;

/// Maintenance sweep: retention delete of old completed rows and reclaim of
/// abandoned active rows past the lock timeout back to retryable state.
pub const MAINTENANCE_SQL: &str = r#"
DELETE FROM queue_jobs
 WHERE state = 'completed' AND updated_at < now() - make_interval(secs => $1)
"#;
pub const REAP_SQL: &str = r#"
UPDATE queue_jobs
   SET state = 'created',
       run_at = now(),
       started_at = NULL,
       updated_at = now()
 WHERE state = 'active' AND started_at <= now() - make_interval(secs => $1)
"#;

#[cfg(test)]
mod tests {
    use super::*;

    // Contract pins: table shape, states, default budget, claim semantics.
    #[test]
    fn migration_sql_matches_contract_shape() {
        assert!(MIGRATION_SQL.contains("CREATE TABLE IF NOT EXISTS queue_jobs"));
        assert!(MIGRATION_SQL.contains("payload       jsonb       NOT NULL"));
        assert!(MIGRATION_SQL.contains("'created', 'active', 'completed', 'failed'"));
        assert!(MIGRATION_SQL.contains("max_attempts  integer     NOT NULL DEFAULT 5"));
        assert!(MIGRATION_SQL.contains("output        jsonb"));
        assert!(MIGRATION_SQL.contains("gen_random_uuid()"));
    }

    #[test]
    fn claim_sql_uses_skip_locked_and_visibility_window() {
        assert!(CLAIM_SQL.contains("FOR UPDATE SKIP LOCKED"));
        assert!(CLAIM_SQL.contains("started_at <= now() - make_interval(secs => $2)"));
        assert!(CLAIM_SQL.contains("attempts + 1"));
    }

    #[test]
    fn fail_sql_encodes_backoff_and_terminal_state() {
        assert!(FAIL_SQL.contains("attempts >= max_attempts"));
        assert!(FAIL_SQL.contains("least(60, 3 * power(2, GREATEST(attempts - 1, 0)))"));
        assert!(FAIL_SQL.contains("'failed' ELSE 'created'"));
    }

    #[test]
    fn maintenance_sweeps_retention_and_reaps_stale_actives() {
        assert!(MAINTENANCE_SQL.contains("state = 'completed'"));
        assert!(REAP_SQL.contains("state = 'active' AND started_at <= now() - make_interval"));
        assert!(REAP_SQL.contains("state = 'created'"));
    }
}
