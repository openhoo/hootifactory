//! Shared Postgres-backed fixed-window throttle buckets. Port of
//! `packages/auth/src/throttle.ts`: the bucket upsert is a single INSERT … ON
//! CONFLICT DO UPDATE whose CASE expressions reset the window when the stored
//! `reset_at` has passed; the bucket key is `sha256(scope || '\0' || key)`.

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};

use db::Db;

use crate::error::AuthResult;

/// A throttle bucket state (`SharedAuthThrottleBucket`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedAuthThrottleBucket {
    pub count: i32,
    /// Epoch milliseconds of the window reset instant.
    pub reset_at_ms: i64,
}

/// Result of consuming one bucket (`SharedAuthThrottleResult`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedAuthThrottleResult {
    NotThrottled { bucket: SharedAuthThrottleBucket },
    Throttled { retry_after: i64, bucket: SharedAuthThrottleBucket },
}

impl SharedAuthThrottleResult {
    /// Whether the request is throttled.
    pub const fn throttled(&self) -> bool {
        matches!(self, Self::Throttled { .. })
    }
}

/// Input for [`consume_shared_auth_throttle_bucket`].
#[derive(Debug, Clone)]
pub struct ConsumeThrottleInput<'a> {
    pub scope: &'a str,
    pub key: &'a str,
    pub window_seconds: i64,
    pub max_attempts: i32,
    /// Overrides `Utc::now()` for deterministic tests.
    pub now: Option<DateTime<Utc>>,
}

fn throttle_bucket_hash(scope: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scope.as_bytes());
    hasher.update([0u8]);
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

/// Seconds until reset, rounded up, never below 1 (`retryAfterSeconds`).
pub fn retry_after_seconds(bucket: &SharedAuthThrottleBucket, now_ms: i64) -> i64 {
    let diff = bucket.reset_at_ms - now_ms;
    (diff.div_euclid(1000) + i64::from(diff % 1000 != 0)).max(1)
}

/// Insert-or-increment the shared bucket for `(scope, key)`
/// (`consumeSharedAuthThrottleBucket`). The CASE-upsert SQL mirrors the TS
/// drizzle `onConflictDoUpdate` byte-for-byte.
pub async fn consume_shared_auth_throttle_bucket(
    db: &Db,
    input: &ConsumeThrottleInput<'_>,
) -> AuthResult<SharedAuthThrottleResult> {
    let now = input.now.unwrap_or_else(Utc::now);
    let reset_at = now + Duration::seconds(input.window_seconds);
    let bucket_hash = throttle_bucket_hash(input.scope, input.key);

    let row = sqlx::query_as::<_, (i32, DateTime<Utc>)>(
        "INSERT INTO auth_throttle_buckets (bucket_hash, scope, count, reset_at) \
         VALUES ($1,$2,1,$3) \
         ON CONFLICT (bucket_hash) DO UPDATE SET \
           count = CASE WHEN auth_throttle_buckets.reset_at <= $4 THEN 1 \
                        ELSE auth_throttle_buckets.count + 1 END, \
           reset_at = CASE WHEN auth_throttle_buckets.reset_at <= $4 THEN $3 \
                           ELSE auth_throttle_buckets.reset_at END, \
           updated_at = $4 \
         RETURNING count, reset_at",
    )
    .bind(&bucket_hash)
    .bind(input.scope)
    .bind(reset_at)
    .bind(now)
    .fetch_one(db.pool())
    .await?;

    let bucket = SharedAuthThrottleBucket { count: row.0, reset_at_ms: row.1.timestamp_millis() };
    if bucket.count <= input.max_attempts {
        return Ok(SharedAuthThrottleResult::NotThrottled { bucket });
    }
    Ok(SharedAuthThrottleResult::Throttled {
        retry_after: retry_after_seconds(&bucket, now.timestamp_millis()),
        bucket,
    })
}

/// Clear one bucket by scope+key (`clearSharedAuthThrottleBucket`).
pub async fn clear_shared_auth_throttle_bucket(db: &Db, scope: &str, key: &str) -> AuthResult<()> {
    sqlx::query("DELETE FROM auth_throttle_buckets WHERE bucket_hash = $1")
        .bind(throttle_bucket_hash(scope, key))
        .execute(db.pool())
        .await?;
    Ok(())
}

/// Delete expired buckets, returning how many were removed
/// (`sweepExpiredAuthThrottleBuckets`).
pub async fn sweep_expired_auth_throttle_buckets(
    db: &Db,
    now: Option<DateTime<Utc>>,
) -> AuthResult<u64> {
    let now = now.unwrap_or_else(Utc::now);
    let result = sqlx::query("DELETE FROM auth_throttle_buckets WHERE reset_at < $1")
        .bind(now)
        .execute(db.pool())
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Port of packages/auth/src/throttle.test.ts (retry-after math only;
    // the SQL paths are covered by the DATABASE_URL-gated suite).
    #[test]
    fn rounds_up_seconds_until_reset_and_never_returns_less_than_one() {
        let now = 1_767_225_600_000i64; // 2026-01-01T00:00:00Z in ms
        let bucket = |reset_at_ms: i64| SharedAuthThrottleBucket { count: 5, reset_at_ms };
        assert_eq!(retry_after_seconds(&bucket(now + 4200), now), 5);
        assert_eq!(retry_after_seconds(&bucket(now - 1000), now), 1);
        assert_eq!(retry_after_seconds(&bucket(now), now), 1);
    }

    #[test]
    fn bucket_hash_is_sha256_of_scope_nul_key() {
        // sha256("login\0alice") — stable, lowercase hex.
        let mut hasher = Sha256::new();
        hasher.update(b"login");
        hasher.update([0u8]);
        hasher.update(b"alice");
        assert_eq!(throttle_bucket_hash("login", "alice"), hex::encode(hasher.finalize()));
        // Distinct scopes never collide on the same key text.
        assert_ne!(throttle_bucket_hash("login", "x"), throttle_bucket_hash("loginx", ""));
    }
}
