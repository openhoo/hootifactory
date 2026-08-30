//! Retention sweeps — verbatim port of the `applyRetention` CTE pipeline from
//! `packages/registry-platform/src/repositories/retention.ts`:
//!
//! 1. rank live versions per package (`created_at DESC, id DESC`) and
//!    soft-delete everything beyond `keep_last_n`;
//! 2. refund artifact quota, soft-delete pruned versions' assets;
//! 3. delete dangling version tags and re-point/recreate the `latest` tag;
//! 4. recompute `packages.latest_version` for every affected package;
//! 5. release CAS blob refs (sorted advisory locks) for digests no surviving
//!    version/asset still needs, refunding org storage; reclaimed digests go
//!    through best-effort GC AFTER commit.
//!
//! Digest candidates come from the module's `referencedDigests` scan hook
//! (passed in by the caller); this layer only validates their digest shape.

use std::collections::BTreeSet;

use db::Db;
use storage::BlobStore;

use crate::content::blobs::{DataResult, delete_unreferenced_cas_blob, internal};
use crate::governance::quota::{adjust_artifacts_used_tx, adjust_storage_used_tx};

/// Extracts a module's metadata-referenced CAS blob digest candidates — the
/// `scan_provider().referenced_digests` hook parameter.
pub type ReferencedDigestsFn<'a> = dyn Fn(&serde_json::Value) -> Vec<String> + Send + Sync + 'a;

/// Validate and dedup the CAS blob digests a module reports for a version's
/// metadata (`versionBlobDigests`). Format-specific shape stays owned by the
/// module; only digest well-formedness is enforced here.
pub fn version_blob_digests(
    metadata: &serde_json::Value,
    extract: &ReferencedDigestsFn<'_>,
) -> Vec<String> {
    if !metadata.is_object() {
        return vec![];
    }
    let mut out = BTreeSet::new();
    for candidate in extract(metadata) {
        if hooti_core::assert_digest(&candidate).is_ok() {
            out.insert(candidate);
        }
    }
    out.into_iter().collect()
}

fn collect_version_digests(
    rows: impl IntoIterator<Item = serde_json::Value>,
    extract: &ReferencedDigestsFn<'_>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for metadata in rows {
        out.extend(version_blob_digests(&metadata, extract));
    }
    out
}

/// Bind helper mirroring TS `uuidValueRows`: a VALUES list of typed NULL-free
/// placeholders `$n`. The SQL text is placeholder-only (no external input), so
/// [`sqlx::AssertSqlSafe`] is sound here.
fn values_binds(start: usize, count: usize) -> String {
    (0..count).map(|i| format!("(${})", start + i)).collect::<Vec<_>>().join(", ")
}

fn assert_sql_safe(
    sql: &str,
) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
}

/// Typed-rows variant of [`assert_sql_safe`].
fn assert_sql_safe_as<T>(
    sql: &str,
) -> sqlx::query::QueryAs<'_, sqlx::Postgres, T, sqlx::postgres::PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow>,
{
    sqlx::query_as(sqlx::AssertSqlSafe(sql))
}

type RetentionTx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;
type PrunedVersion = (uuid::Uuid, uuid::Uuid, serde_json::Value);

async fn repository_org_id(db: &Db, repository_id: uuid::Uuid) -> DataResult<Option<uuid::Uuid>> {
    let row: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT org_id FROM repositories WHERE id = $1 LIMIT 1")
            .bind(repository_id)
            .fetch_optional(db.pool())
            .await
            .map_err(|error| internal("retention repo load", error))?;
    Ok(row.map(|(org_id,)| org_id))
}

async fn prune_versions(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    keep_last_n: i64,
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<Vec<PrunedVersion>> {
    assert_sql_safe_as(
        "WITH ranked AS ( \
             SELECT pv.id, pv.package_id AS package_id, pv.metadata, row_number() OVER ( \
                 PARTITION BY pv.package_id ORDER BY pv.created_at DESC, pv.id DESC) AS rn \
             FROM package_versions pv \
             INNER JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND pv.deleted_at IS NULL \
         ), prune_set AS ( \
             SELECT id, package_id, metadata FROM ranked WHERE rn > $2 \
         ) \
         UPDATE package_versions pv SET deleted_at = $3, updated_at = $3 \
         FROM prune_set WHERE pv.id = prune_set.id \
         RETURNING pv.id, pv.package_id, pv.metadata",
    )
    .bind(repository_id)
    .bind(keep_last_n)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| internal("retention prune", error))
}

fn pruned_version_state(
    rows: &[PrunedVersion],
    extract: &ReferencedDigestsFn<'_>,
) -> (Vec<uuid::Uuid>, BTreeSet<uuid::Uuid>, BTreeSet<String>) {
    let ids = rows.iter().map(|(id, _, _)| *id).collect();
    let package_ids = rows.iter().map(|(_, package_id, _)| *package_id).collect();
    let digests =
        collect_version_digests(rows.iter().map(|(_, _, metadata)| metadata.clone()), extract);
    (ids, package_ids, digests)
}

async fn delete_pruned_assets(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    pruned_ids: &[uuid::Uuid],
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<Vec<String>> {
    let sql = format!(
        "WITH pruned_ids(id) AS (VALUES {}) \
         UPDATE registry_assets SET deleted_at = $1, updated_at = $1 \
         WHERE registry_assets.repository_id = $2 \
           AND registry_assets.package_version_id IN (SELECT id FROM pruned_ids) \
           AND registry_assets.deleted_at IS NULL \
         RETURNING digest",
        values_binds(3, pruned_ids.len())
    );
    let mut query = assert_sql_safe_as::<(String,)>(&sql).bind(now).bind(repository_id);
    for id in pruned_ids {
        query = query.bind(id);
    }
    query
        .fetch_all(&mut **tx)
        .await
        .map(|rows| rows.into_iter().map(|(digest,)| digest).collect())
        .map_err(|error| internal("retention assets", error))
}

async fn delete_pruned_tags(
    tx: &mut RetentionTx<'_>,
    pruned_ids: &[uuid::Uuid],
) -> DataResult<Vec<(uuid::Uuid, String)>> {
    let sql = format!(
        "WITH pruned_ids(id) AS (VALUES {}) \
         DELETE FROM version_tags WHERE version_id IN (SELECT id FROM pruned_ids) \
         RETURNING package_id, tag",
        values_binds(1, pruned_ids.len())
    );
    let mut query = assert_sql_safe_as(&sql);
    for id in pruned_ids {
        query = query.bind(*id);
    }
    query.fetch_all(&mut **tx).await.map_err(|error| internal("retention tags", error))
}

async fn update_latest_versions(
    tx: &mut RetentionTx<'_>,
    package_ids: &BTreeSet<uuid::Uuid>,
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<()> {
    let sql = format!(
        "WITH affected(package_id) AS (VALUES {}), \
         latest AS ( \
             SELECT DISTINCT ON (pv.package_id) pv.package_id, pv.version \
             FROM package_versions pv INNER JOIN affected a ON a.package_id = pv.package_id \
             WHERE pv.deleted_at IS NULL \
             ORDER BY pv.package_id, pv.created_at DESC, pv.id DESC \
         ) \
         UPDATE packages p SET latest_version = latest.version, updated_at = $N1 \
         FROM affected a LEFT JOIN latest ON latest.package_id = a.package_id \
         WHERE p.id = a.package_id",
        values_binds(1, package_ids.len())
    )
    .replace("$N1", &format!("${}", package_ids.len() + 1));
    let mut query = assert_sql_safe(&sql);
    for package_id in package_ids {
        query = query.bind(package_id);
    }
    query
        .bind(now)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|error| internal("retention latest", error))
}

async fn recreate_latest_tags(
    tx: &mut RetentionTx<'_>,
    deleted_tags: &[(uuid::Uuid, String)],
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<()> {
    let package_ids: BTreeSet<uuid::Uuid> = deleted_tags
        .iter()
        .filter(|(_, tag)| tag == "latest")
        .map(|(package_id, _)| *package_id)
        .collect();
    if package_ids.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "WITH affected(package_id) AS (VALUES {}), \
         latest AS ( \
             SELECT DISTINCT ON (pv.package_id) pv.package_id, pv.id \
             FROM package_versions pv INNER JOIN affected a ON a.package_id = pv.package_id \
             WHERE pv.deleted_at IS NULL \
             ORDER BY pv.package_id, pv.created_at DESC, pv.id DESC \
         ) \
         INSERT INTO version_tags (package_id, tag, version_id, created_at, updated_at) \
         SELECT package_id, 'latest', id, $N1, $N1 FROM latest \
         ON CONFLICT (package_id, tag) DO UPDATE \
             SET version_id = EXCLUDED.version_id, updated_at = EXCLUDED.updated_at",
        values_binds(1, package_ids.len())
    )
    .replace("$N1", &format!("${}", package_ids.len() + 1));
    let mut query = assert_sql_safe(&sql);
    for package_id in &package_ids {
        query = query.bind(package_id);
    }
    query
        .bind(now)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|error| internal("retention recreate", error))
}

async fn live_digest_set(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    candidates: &[String],
    extract: &ReferencedDigestsFn<'_>,
) -> DataResult<BTreeSet<String>> {
    let sql = format!(
        "WITH candidate_digests(digest) AS (VALUES {}) \
         SELECT DISTINCT ra.digest FROM registry_assets ra \
         INNER JOIN package_versions pv ON pv.id = ra.package_version_id \
         WHERE ra.repository_id = $1 AND ra.deleted_at IS NULL AND pv.deleted_at IS NULL \
           AND ra.digest IN (SELECT digest FROM candidate_digests)",
        values_binds(2, candidates.len())
    );
    let mut query = assert_sql_safe_as::<(String,)>(&sql).bind(repository_id);
    for digest in candidates {
        query = query.bind(digest.clone());
    }
    let asset_rows = query
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| internal("retention live assets", error))?;
    let mut live: BTreeSet<String> = asset_rows.into_iter().map(|(digest,)| digest).collect();
    let versions: Vec<(serde_json::Value,)> = sqlx::query_as(
        "SELECT pv.metadata FROM package_versions pv \
         INNER JOIN packages p ON p.id = pv.package_id \
         WHERE p.repository_id = $1 AND pv.deleted_at IS NULL",
    )
    .bind(repository_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| internal("retention live versions", error))?;
    live.extend(collect_version_digests(versions.into_iter().map(|(metadata,)| metadata), extract));
    Ok(live)
}

async fn soft_delete_release_assets(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    digests: &[String],
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<()> {
    let sql = format!(
        "WITH candidate_digests(digest) AS (VALUES {}) \
         UPDATE registry_assets SET deleted_at = $1, updated_at = $1 \
         WHERE repository_id = $2 AND deleted_at IS NULL \
           AND digest IN (SELECT digest FROM candidate_digests)",
        values_binds(3, digests.len())
    );
    let mut query = assert_sql_safe(&sql).bind(now).bind(repository_id);
    for digest in digests {
        query = query.bind(digest.clone());
    }
    query
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|error| internal("retention asset release", error))
}

async fn lock_release_digests(tx: &mut RetentionTx<'_>, digests: &[String]) -> DataResult<()> {
    let sql = format!(
        "WITH candidate_digests(digest) AS (VALUES {}) \
         SELECT pg_advisory_xact_lock(hashtextextended(digest, 0)) \
         FROM candidate_digests ORDER BY digest",
        values_binds(1, digests.len())
    );
    let mut query = assert_sql_safe(&sql);
    for digest in digests {
        query = query.bind(digest.clone());
    }
    query.fetch_all(&mut **tx).await.map(|_| ()).map_err(|error| internal("retention locks", error))
}

async fn delete_blob_refs(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    digests: &[String],
) -> DataResult<BTreeSet<String>> {
    let sql = format!(
        "WITH candidate_digests(digest) AS (VALUES {}) \
         DELETE FROM blob_refs br USING candidate_digests \
         WHERE br.repository_id = $1 AND br.digest = candidate_digests.digest \
         RETURNING br.digest",
        values_binds(2, digests.len())
    );
    let mut query = assert_sql_safe_as::<(String,)>(&sql).bind(repository_id);
    for digest in digests {
        query = query.bind(digest.clone());
    }
    query
        .fetch_all(&mut **tx)
        .await
        .map(|rows| rows.into_iter().map(|(digest,)| digest).collect())
        .map_err(|error| internal("retention ref delete", error))
}

async fn account_released_blobs(
    tx: &mut RetentionTx<'_>,
    org_id: uuid::Uuid,
    digests: &BTreeSet<String>,
) -> DataResult<Vec<String>> {
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "WITH released_digests(digest) AS (VALUES {}) \
         SELECT b.digest, b.ref_count, b.size_bytes, EXISTS ( \
             SELECT 1 FROM blob_refs br \
             INNER JOIN repositories r ON r.id = br.repository_id \
             WHERE r.org_id = $1 AND br.digest = b.digest \
         ) FROM blobs b \
         INNER JOIN released_digests ON released_digests.digest = b.digest",
        values_binds(2, digests.len())
    );
    let mut query = assert_sql_safe_as::<(String, i32, i64, bool)>(&sql).bind(org_id);
    for digest in digests {
        query = query.bind(digest.clone());
    }
    let rows =
        query.fetch_all(&mut **tx).await.map_err(|error| internal("retention blobs", error))?;
    let storage_delta =
        rows.iter().filter(|(_, _, _, referenced)| !referenced).map(|(_, _, size, _)| -*size).sum();
    if storage_delta != 0 {
        adjust_storage_used_tx(&mut **tx, org_id, storage_delta).await?;
    }
    Ok(rows
        .into_iter()
        .filter(|(_, ref_count, _, _)| *ref_count <= 0)
        .map(|(digest, _, _, _)| digest)
        .collect())
}

async fn release_pruned_digests(
    tx: &mut RetentionTx<'_>,
    repository_id: uuid::Uuid,
    org_id: uuid::Uuid,
    candidates: BTreeSet<String>,
    extract: &ReferencedDigestsFn<'_>,
    now: chrono::DateTime<chrono::Utc>,
) -> DataResult<Vec<String>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let candidate_list: Vec<String> = candidates.into_iter().collect();
    let live = live_digest_set(tx, repository_id, &candidate_list, extract).await?;
    let release: Vec<String> =
        candidate_list.into_iter().filter(|digest| !live.contains(digest)).collect();
    if release.is_empty() {
        return Ok(Vec::new());
    }
    soft_delete_release_assets(tx, repository_id, &release, now).await?;
    lock_release_digests(tx, &release).await?;
    let released = delete_blob_refs(tx, repository_id, &release).await?;
    account_released_blobs(tx, org_id, &released).await
}

/// Soft-delete versions beyond the newest `keepLastN` per package, atomically,
/// and reclaim blob references (and CAS bytes/quota) for any digest no
/// surviving version still needs. Returns the count pruned.
pub async fn apply_retention(
    db: &Db,
    storage: &dyn BlobStore,
    repository_id: uuid::Uuid,
    keep_last_n: i64,
    extract_digests: &ReferencedDigestsFn<'_>,
    gc_grace_seconds: i64,
) -> DataResult<i64> {
    let Some(org_id) = repository_org_id(db, repository_id).await? else { return Ok(0) };
    let mut tx = db.pool().begin().await.map_err(|e| internal("retention tx", e))?;
    let now = chrono::Utc::now();
    let pruned_rows = prune_versions(&mut tx, repository_id, keep_last_n, now).await?;
    if pruned_rows.is_empty() {
        return Ok(0);
    }
    let pruned_count = pruned_rows.len() as i64;
    let (pruned_ids, package_ids, mut pruned_digests) =
        pruned_version_state(&pruned_rows, extract_digests);
    adjust_artifacts_used_tx(&mut *tx, org_id, -pruned_count).await?;
    pruned_digests.extend(delete_pruned_assets(&mut tx, repository_id, &pruned_ids, now).await?);
    let deleted_tags = delete_pruned_tags(&mut tx, &pruned_ids).await?;
    update_latest_versions(&mut tx, &package_ids, now).await?;
    recreate_latest_tags(&mut tx, &deleted_tags, now).await?;
    let cas_to_delete = release_pruned_digests(
        &mut tx,
        repository_id,
        org_id,
        pruned_digests,
        extract_digests,
        now,
    )
    .await?;

    tx.commit().await.map_err(|e| internal("retention commit", e))?;

    // Post-commit best-effort GC of zero-ref objects (concurrent uploads may
    // have reactivated them; the reclaim re-checks under the digest lock).
    for digest in cas_to_delete {
        delete_unreferenced_cas_blob(db, storage, &digest, gc_grace_seconds).await;
    }
    Ok(pruned_count)
}
