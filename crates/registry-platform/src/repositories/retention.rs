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
    let repo: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT org_id FROM repositories WHERE id = $1 LIMIT 1")
            .bind(repository_id)
            .fetch_optional(db.pool())
            .await
            .map_err(|e| internal("retention repo load", e))?;
    let Some((org_id,)) = repo else { return Ok(0) };

    // Digests whose CAS object may be deleted after commit (refCount hit 0).
    let mut cas_to_delete: Vec<String> = Vec::new();

    let mut tx = db.pool().begin().await.map_err(|e| internal("retention tx", e))?;
    let now = chrono::Utc::now();

    // 1. Rank + prune (keepLastN CTE ported verbatim).
    let pruned_rows: Vec<(uuid::Uuid, uuid::Uuid, serde_json::Value)> = assert_sql_safe_as(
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
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| internal("retention prune", e))?;
    if pruned_rows.is_empty() {
        return Ok(0);
    }

    let pruned_ids: Vec<uuid::Uuid> = pruned_rows.iter().map(|(id, _, _)| *id).collect();
    let pruned_package_ids: BTreeSet<uuid::Uuid> =
        pruned_rows.iter().map(|(_, pid, _)| *pid).collect();
    let mut pruned_digests = collect_version_digests(
        pruned_rows.iter().map(|(_, _, metadata)| metadata.clone()),
        extract_digests,
    );

    adjust_artifacts_used_tx(&mut *tx, org_id, -(pruned_rows.len() as i64)).await?;

    // 2. Soft-delete assets bound to pruned versions; their digests join the
    //    candidate set.
    let assets_sql = format!(
        "WITH pruned_ids(id) AS (VALUES {}) \
         UPDATE registry_assets SET deleted_at = $1, updated_at = $1 \
         WHERE registry_assets.repository_id = $2 \
           AND registry_assets.package_version_id IN (SELECT id FROM pruned_ids) \
           AND registry_assets.deleted_at IS NULL \
         RETURNING digest",
        values_binds(3, pruned_ids.len())
    );
    let mut assets_query = assert_sql_safe_as::<(String,)>(&assets_sql);
    assets_query = assets_query.bind(now).bind(repository_id);
    for id in &pruned_ids {
        assets_query = assets_query.bind(id);
    }
    let pruned_assets: Vec<(String,)> =
        assets_query.fetch_all(&mut *tx).await.map_err(|e| internal("retention assets", e))?;
    for (digest,) in pruned_assets {
        pruned_digests.insert(digest);
    }

    // 3. Delete tags pointing at pruned versions; remember who lost `latest`.
    let deleted_tags_sql = format!(
        "WITH pruned_ids(id) AS (VALUES {}) \
         DELETE FROM version_tags WHERE version_id IN (SELECT id FROM pruned_ids) \
         RETURNING package_id, tag",
        values_binds(1, pruned_ids.len())
    );
    let mut tags_query = assert_sql_safe_as::<(uuid::Uuid, String)>(&deleted_tags_sql);
    for id in &pruned_ids {
        tags_query = tags_query.bind(*id);
    }
    let deleted_tags: Vec<(uuid::Uuid, String)> =
        tags_query.fetch_all(&mut *tx).await.map_err(|e| internal("retention tags", e))?;

    // 4. Recompute latest_version for every affected package (NULL when none).
    let latest_sql = format!(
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
        values_binds(1, pruned_package_ids.len())
    )
    .replace("$N1", &format!("${}", pruned_package_ids.len() + 1));
    {
        let mut q = assert_sql_safe(&latest_sql);
        for pid in &pruned_package_ids {
            q = q.bind(pid);
        }
        q.bind(now).execute(&mut *tx).await.map_err(|e| internal("retention latest", e))?;
    }

    // 4b. Recreate the `latest` tag on packages that just lost theirs.
    let latest_tag_package_ids: BTreeSet<uuid::Uuid> =
        deleted_tags.iter().filter(|(_, tag)| tag == "latest").map(|(pid, _)| *pid).collect();
    if !latest_tag_package_ids.is_empty() {
        let recreate_sql = format!(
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
            values_binds(1, latest_tag_package_ids.len())
        )
        .replace("$N1", &format!("${}", latest_tag_package_ids.len() + 1));
        let mut q = assert_sql_safe(&recreate_sql);
        for pid in &latest_tag_package_ids {
            q = q.bind(pid);
        }
        q.bind(now).execute(&mut *tx).await.map_err(|e| internal("retention recreate", e))?;
    }

    // 5. Release CAS refs no surviving evidence still needs.
    if !pruned_digests.is_empty() {
        // Keep digests referenced by any surviving version-linked asset or
        // live version's metadata. Path-addressed formats may leave old assets
        // without package_version_id; those unlinked rows are retention
        // targets, not keep-set evidence (TS comment preserved).
        let digest_list: Vec<String> = pruned_digests.iter().cloned().collect();
        let live_assets_sql = format!(
            "WITH candidate_digests(digest) AS (VALUES {}) \
             SELECT DISTINCT ra.digest FROM registry_assets ra \
             INNER JOIN package_versions pv ON pv.id = ra.package_version_id \
             WHERE ra.repository_id = $1 AND ra.deleted_at IS NULL AND pv.deleted_at IS NULL \
               AND ra.digest IN (SELECT digest FROM candidate_digests)",
            values_binds(2, digest_list.len())
        );
        let mut qa = assert_sql_safe_as::<(String,)>(&live_assets_sql).bind(repository_id);
        for d in &digest_list {
            qa = qa.bind(d.clone());
        }
        let live_asset_rows: Vec<(String,)> =
            qa.fetch_all(&mut *tx).await.map_err(|e| internal("retention live assets", e))?;

        let mut live_digests: BTreeSet<String> =
            live_asset_rows.into_iter().map(|(d,)| d).collect();
        let live_versions: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT pv.metadata FROM package_versions pv \
             INNER JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND pv.deleted_at IS NULL",
        )
        .bind(repository_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| internal("retention live versions", e))?;
        live_digests.extend(collect_version_digests(
            live_versions.into_iter().map(|(m,)| m),
            extract_digests,
        ));

        let release_digests: Vec<String> =
            digest_list.iter().filter(|d| !live_digests.contains(*d)).cloned().collect();

        if !release_digests.is_empty() {
            let n = release_digests.len();
            let soft_delete_assets_sql = format!(
                "WITH candidate_digests(digest) AS (VALUES {}) \
                 UPDATE registry_assets SET deleted_at = $1, updated_at = $1 \
                 WHERE repository_id = $2 AND deleted_at IS NULL \
                   AND digest IN (SELECT digest FROM candidate_digests)",
                values_binds(3, n)
            );
            let mut q = assert_sql_safe(&soft_delete_assets_sql).bind(now).bind(repository_id);
            for d in &release_digests {
                q = q.bind(d.clone());
            }
            q.execute(&mut *tx).await.map_err(|e| internal("retention asset release", e))?;

            // Sorted-digest advisory locks (deadlock-safe order).
            let lock_sql = format!(
                "WITH candidate_digests(digest) AS (VALUES {}) \
                 SELECT pg_advisory_xact_lock(hashtextextended(digest, 0)) \
                 FROM candidate_digests ORDER BY digest",
                values_binds(1, n)
            );
            let mut ql = assert_sql_safe(&lock_sql);
            for d in &release_digests {
                ql = ql.bind(d.clone());
            }
            ql.fetch_all(&mut *tx).await.map_err(|e| internal("retention locks", e))?;

            let delete_refs_sql = format!(
                "WITH candidate_digests(digest) AS (VALUES {}) \
                 DELETE FROM blob_refs br USING candidate_digests \
                 WHERE br.repository_id = $1 AND br.digest = candidate_digests.digest \
                 RETURNING br.digest",
                values_binds(2, n)
            );
            let mut qr = assert_sql_safe_as::<(String,)>(&delete_refs_sql).bind(repository_id);
            for d in &release_digests {
                qr = qr.bind(d.clone());
            }
            let deleted_refs: Vec<(String,)> =
                qr.fetch_all(&mut *tx).await.map_err(|e| internal("retention ref delete", e))?;
            let released_digests: BTreeSet<String> =
                deleted_refs.into_iter().map(|(d,)| d).collect();

            if !released_digests.is_empty() {
                let rn = released_digests.len();
                let blob_state_sql = format!(
                    "WITH released_digests(digest) AS (VALUES {}) \
                     SELECT b.digest, b.ref_count, b.size_bytes, EXISTS ( \
                         SELECT 1 FROM blob_refs br \
                         INNER JOIN repositories r ON r.id = br.repository_id \
                         WHERE r.org_id = $1 AND br.digest = b.digest \
                     ) FROM blobs b \
                     INNER JOIN released_digests ON released_digests.digest = b.digest",
                    values_binds(2, rn)
                );
                let mut qb =
                    assert_sql_safe_as::<(String, i32, i64, bool)>(&blob_state_sql).bind(org_id);
                for d in &released_digests {
                    qb = qb.bind(d.clone());
                }
                let released_blobs: Vec<(String, i32, i64, bool)> =
                    qb.fetch_all(&mut *tx).await.map_err(|e| internal("retention blobs", e))?;
                let mut storage_delta: i64 = 0;
                for (digest, ref_count, size_bytes, still_referenced_by_org) in released_blobs {
                    if !still_referenced_by_org {
                        storage_delta -= size_bytes;
                    }
                    if ref_count <= 0 {
                        cas_to_delete.push(digest);
                    }
                }
                if storage_delta != 0 {
                    adjust_storage_used_tx(&mut *tx, org_id, storage_delta).await?;
                }
            }
        }
    }

    tx.commit().await.map_err(|e| internal("retention commit", e))?;

    // Post-commit best-effort GC of zero-ref objects (concurrent uploads may
    // have reactivated them; the reclaim re-checks under the digest lock).
    for digest in cas_to_delete {
        delete_unreferenced_cas_blob(db, storage, &digest, gc_grace_seconds).await;
    }
    Ok(pruned_rows.len() as i64)
}
