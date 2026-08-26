//! Raw SQL text for the scan-worker's durable writes. Kept as named constants
//! so tests can assert fence semantics byte-for-byte (TS parity with drizzle
//! SQL-text assertions).

/// Claim status value bound into [`CLAIMED_ATTEMPT_FILTER_SQL`].
pub const PENDING: &str = "pending";
/// Processing status value — the claim fence state.
pub const PROCESSING: &str = "processing";

/// Atomic batch claim (`claimScanIntents`): SKIP LOCKED + attempts-as-token,
/// with the per-publish-generation budget reset on a NULL last_error.
pub const CLAIM_SQL: &str = "\
with claimed as (
  select id
  from scan_outbox
  where status = $1 and next_attempt_at <= now()
  order by next_attempt_at asc, created_at asc
  limit $2
  for update skip locked
)
update scan_outbox so
   set status = 'processing',
       attempts = case when so.last_error is null then 1 else so.attempts + 1 end,
       locked_at = now(),
       updated_at = now()
  from claimed
 where so.id = claimed.id
returning so.id, so.artifact_id as \"artifactId\", so.attempts, so.telemetry";

/// Blob-GC candidate selection (`sweepUnreferencedCasBlobs` CTE port):
/// unreferenced `pending_delete` rows past their grace window, oldest first,
/// SKIP LOCKED so concurrent workers never race one digest.
pub const BLOB_GC_CANDIDATES_SQL: &str = "\
with candidates as (
  select digest
  from blobs
  where ref_count = 0
    and state = 'pending_delete'
    and (pending_since is null or pending_since <= $1)
  order by pending_since asc nulls first, digest asc
  limit $2
  for update skip locked
)
select digest from candidates";

/// Stuck-scan reclaim (`reclaimStuckScans`): exhaust to 'failed' once
/// attempts reach the cap, otherwise retry immediately. Attempts was already
/// incremented at claim time, mirroring markFailed.
pub const RECLAIM_STUCK_SQL: &str = "\
UPDATE scan_outbox SET \
    status = case when attempts >= $2 then 'failed' else 'pending' end, \
    locked_at = NULL, next_attempt_at = now(), \
    last_error = 'reclaimed: worker stopped while processing', updated_at = now() \
WHERE status = 'processing' AND locked_at < now() - make_interval(secs => $1) \
RETURNING id";

/// Scheduled-retention policy selection (`applyDueRetentionPolicies`): only
/// concrete-repository policies, oldest first, bounded by the batch limit.
pub const RETENTION_POLICIES_SQL: &str = "\
SELECT id, repository_id, action, rules FROM retention_policies \
WHERE repository_id IS NOT NULL \
ORDER BY created_at ASC, id ASC LIMIT $1";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Fence-text assertions (parity with TS claimedAttemptFilter /
    // claimStillHeld SQL-shape tests).
    #[test]
    fn claim_sql_claims_with_skip_locked_and_generation_reset() {
        assert!(CLAIM_SQL.contains("for update skip locked"));
        assert!(CLAIM_SQL.contains("where status = $1 and next_attempt_at <= now()"));
        assert!(CLAIM_SQL.contains(
            "attempts = case when so.last_error is null then 1 else so.attempts + 1 end"
        ));
        assert!(CLAIM_SQL.contains("returning so.id, so.artifact_id as \"artifactId\""));
    }

    #[test]
    fn blob_gc_candidates_filter_on_zero_refs_and_grace() {
        assert!(BLOB_GC_CANDIDATES_SQL.contains("ref_count = 0"));
        assert!(BLOB_GC_CANDIDATES_SQL.contains("state = 'pending_delete'"));
        assert!(BLOB_GC_CANDIDATES_SQL.contains("(pending_since is null or pending_since <= $1)"));
        assert!(
            BLOB_GC_CANDIDATES_SQL.contains("order by pending_since asc nulls first, digest asc")
        );
        assert!(BLOB_GC_CANDIDATES_SQL.contains("limit $2"));
        assert!(BLOB_GC_CANDIDATES_SQL.contains("for update skip locked"));
    }

    #[test]
    fn reclaim_sql_exhausts_at_the_attempts_cap() {
        assert!(
            RECLAIM_STUCK_SQL.contains("case when attempts >= $2 then 'failed' else 'pending' end")
        );
        assert!(RECLAIM_STUCK_SQL.contains("locked_at < now() - make_interval(secs => $1)"));
        assert!(RECLAIM_STUCK_SQL.contains("'reclaimed: worker stopped while processing'"));
    }

    #[test]
    fn retention_selection_excludes_org_wide_rows() {
        assert!(RETENTION_POLICIES_SQL.contains("WHERE repository_id IS NOT NULL"));
        assert!(RETENTION_POLICIES_SQL.contains("ORDER BY created_at ASC, id ASC LIMIT $1"));
    }
}
