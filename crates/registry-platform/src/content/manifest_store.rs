//! OCI-style content-manifest store — port of
//! `packages/registry-platform/src/content/manifest-store.ts`.
//!
//! `content_manifests.raw` holds the EXACT manifest bytes (as text) so content
//! digests stay byte-exact. `package_versions.metadata` is SINGLE-encoded jsonb
//! in this baseline, so digest extraction reads `metadata ->> 'digest'`
//! directly — no double-decode round-trip.
//!
//! Manifest writes and unassociated deletes serialize on one advisory lock
//! keyed `content_manifest:<repository_id>:<digest>` so a concurrent delete can
//! never cascade-remove a tag a push just created.

use db::Db;
use hooti_core::Errors;
use hooti_core::RegistryError;

use super::blobs::{lock_digest_tx, lock_digests_tx};

pub type DataResult<T> = Result<T, RegistryError>;

fn internal(context: &'static str, err: impl std::fmt::Display) -> RegistryError {
    tracing::error!(context, error = %err, "manifest-store failure");
    RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("{context} failed"),
    )
}

/// Advisory-lock key scoping a manifest to its repository+digest — printable
/// delimiter because advisory-lock bind text cannot contain NUL bytes; the id
/// is a UUID so `:` is unambiguous.
pub fn manifest_lock_key(repository_id: uuid::Uuid, digest: &str) -> String {
    format!("content_manifest:{repository_id}:{digest}")
}

/// In-code counterpart (`packageVersionMetadataDigest`): single-encoded object,
/// read directly.
pub fn package_version_metadata_digest(metadata: &serde_json::Value) -> Option<String> {
    metadata.get("digest").and_then(|v| v.as_str()).map(str::to_owned)
}

// ---- existence probes -------------------------------------------------------

/// Blob-ref digests already present for `(repo, scope)` among the candidates
/// (`listExistingContentBlobRefDigests`).
pub async fn list_existing_content_blob_ref_digests(
    db: &Db,
    repository_id: uuid::Uuid,
    scope: &str,
    digests: &[String],
) -> DataResult<Vec<String>> {
    if digests.is_empty() {
        return Ok(vec![]);
    }
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT digest FROM blob_refs WHERE repository_id = $1 AND scope = $2 AND digest = ANY($3)",
    )
    .bind(repository_id)
    .bind(scope)
    .bind(digests)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("blob ref digests", e))?;
    Ok(rows.into_iter().map(|(d,)| d).collect())
}

/// Digests already referenced by tag or live version pin
/// (`listExistingContentManifestDigests`) — two independent reads, fired
/// concurrently like TS.
pub async fn list_existing_content_manifest_digests(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
    digests: &[String],
) -> DataResult<Vec<String>> {
    if digests.is_empty() {
        return Ok(vec![]);
    }
    let tagged_fut = async {
        sqlx::query_as::<_, (String,)>(
            "SELECT cm.digest FROM content_tags ct \
             INNER JOIN content_manifests cm ON cm.id = ct.manifest_id \
             WHERE ct.package_id = $1 AND cm.repository_id = $2 AND cm.digest = ANY($3)",
        )
        .bind(package_id)
        .bind(repository_id)
        .bind(digests)
        .fetch_all(db.pool())
        .await
        .map_err(|e| internal("existing manifests tagged", e))
    };
    let version_fut = async {
        sqlx::query_as::<_, (String,)>(
            "SELECT pv.version FROM package_versions pv \
             INNER JOIN content_manifests cm ON cm.repository_id = $2 AND cm.digest = pv.version \
             WHERE pv.package_id = $1 AND pv.deleted_at IS NULL AND pv.version = ANY($3)",
        )
        .bind(package_id)
        .bind(repository_id)
        .bind(digests)
        .fetch_all(db.pool())
        .await
        .map_err(|e| internal("existing manifests versions", e))
    };
    let (tagged, versioned) = tokio::join!(tagged_fut, version_fut);
    let (tagged, versioned) = (tagged?, versioned?);
    let mut out = std::collections::BTreeSet::new();
    for (d,) in tagged.into_iter().chain(versioned) {
        out.insert(d);
    }
    Ok(out.into_iter().collect())
}

/// Replace a manifest's blob-ref fan-out atomically
/// (`replaceContentManifestBlobRefs`).
pub async fn replace_content_manifest_blob_refs(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
    manifest_id: uuid::Uuid,
    digests: &[String],
) -> DataResult<()> {
    let mut unique: Vec<String> = digests.to_vec();
    unique.sort();
    unique.dedup();
    let mut tx = db.pool().begin().await.map_err(|e| internal("refs tx", e))?;
    sqlx::query(
        "DELETE FROM content_blob_refs WHERE repository_id = $1 AND package_id = $2 AND manifest_id = $3",
    )
    .bind(repository_id)
    .bind(package_id)
    .bind(manifest_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal("refs clear", e))?;
    if !unique.is_empty() {
        sqlx::query(
            "INSERT INTO content_blob_refs (repository_id, package_id, manifest_id, blob_digest) \
             SELECT $1, $2, $3, d FROM unnest($4::text[]) AS t(d) ON CONFLICT DO NOTHING",
        )
        .bind(repository_id)
        .bind(package_id)
        .bind(manifest_id)
        .bind(&unique)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("refs insert", e))?;
    }
    tx.commit().await.map_err(|e| internal("refs commit", e))?;
    Ok(())
}

/// Manifest digests referencing a blob through tags or live version pins
/// (`listContentManifestDigestsReferencingBlob`) — hottest container-registry
/// read path; both legs run concurrently.
pub async fn list_content_manifest_digests_referencing_blob(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
    digest: &str,
) -> DataResult<Vec<String>> {
    let tagged_fut = async {
        sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT cm.digest FROM content_blob_refs cbr \
             INNER JOIN content_manifests cm ON cm.id = cbr.manifest_id \
             INNER JOIN content_tags ct ON ct.package_id = cbr.package_id AND ct.manifest_id = cbr.manifest_id \
             WHERE cbr.repository_id = $1 AND cbr.package_id = $2 AND cbr.blob_digest = $3",
        )
        .bind(repository_id)
        .bind(package_id)
        .bind(digest)
        .fetch_all(db.pool())
        .await
    };
    let version_fut = async {
        // Single-encoded convention: extract straight from the jsonb object.
        sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT cm.digest FROM content_blob_refs cbr \
             INNER JOIN content_manifests cm ON cm.id = cbr.manifest_id \
             INNER JOIN package_versions pv ON pv.package_id = cbr.package_id \
                 AND cm.digest = COALESCE(pv.metadata ->> 'digest', pv.metadata ->> 'blobDigest') \
                 AND pv.deleted_at IS NULL \
             WHERE cbr.repository_id = $1 AND cbr.package_id = $2 AND cbr.blob_digest = $3",
        )
        .bind(repository_id)
        .bind(package_id)
        .bind(digest)
        .fetch_all(db.pool())
        .await
    };
    let (tagged, versioned) = tokio::join!(tagged_fut, version_fut);
    let (tagged, versioned) = (
        tagged.map_err(|e| internal("referencing tagged", e))?,
        versioned.map_err(|e| internal("referencing versions", e))?,
    );
    let mut out = std::collections::BTreeSet::new();
    for d in tagged.into_iter().chain(versioned) {
        out.insert(d);
    }
    Ok(out.into_iter().collect())
}

// ---- commit / resolve / delete ---------------------------------------------

/// Input to [`commit_content_manifest`] — parsed denormalized fields plus the
/// exact raw bytes.
#[derive(Debug, Clone)]
pub struct UpsertContentManifestInput {
    pub digest: String,
    pub media_type: String,
    pub artifact_type: Option<String>,
    pub subject_digest: Option<String>,
    /// Exact manifest bytes as stored/served (stored as text).
    pub raw: String,
    pub size_bytes: i64,
    pub config_digest: Option<String>,
}

/// Atomically upsert a manifest and (re)point its tags under a single advisory
/// lock keyed on (repo, digest) (`commitContentManifest`). When `blob_digests`
/// is set, ref existence is re-asserted under per-digest locks so a concurrent
/// delete cannot release them before the manifest becomes visible.
#[allow(clippy::too_many_arguments)]
pub async fn commit_content_manifest(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
    manifest: UpsertContentManifestInput,
    tags: &[String],
    blob_digests: Option<(&str, &[String])>,
) -> DataResult<(uuid::Uuid, uuid::Uuid, String)> {
    let mut tx = db.pool().begin().await.map_err(|e| internal("manifest tx", e))?;
    lock_digest_tx(&mut tx, &manifest_lock_key(repository_id, &manifest.digest)).await?;

    if let Some((scope, digests)) = blob_digests {
        let mut sorted = digests.to_vec();
        sorted.sort();
        sorted.dedup();
        if !sorted.is_empty() {
            lock_digests_tx(&mut tx, &sorted).await?;
            let present: Vec<(String,)> = sqlx::query_as(
                "SELECT digest FROM blob_refs WHERE repository_id = $1 AND scope = $2 AND digest = ANY($3)",
            )
            .bind(repository_id)
            .bind(scope)
            .bind(&sorted)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| internal("manifest blob refs", e))?;
            let have: std::collections::HashSet<String> =
                present.into_iter().map(|(d,)| d).collect();
            let missing: Vec<String> =
                sorted.iter().filter(|d| !have.contains(*d)).cloned().collect();
            if !missing.is_empty() {
                return Err(Errors::manifest_blob_unknown(Some(
                    serde_json::json!({ "missing": missing }),
                )));
            }
        }
    }

    let row: (uuid::Uuid, uuid::Uuid, String) = sqlx::query_as(
        "INSERT INTO content_manifests \
             (repository_id, digest, media_type, artifact_type, subject_digest, raw, size_bytes, config_digest) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (repository_id, digest) DO UPDATE SET \
             raw = EXCLUDED.raw, media_type = EXCLUDED.media_type, \
             artifact_type = EXCLUDED.artifact_type, size_bytes = EXCLUDED.size_bytes, \
             subject_digest = EXCLUDED.subject_digest, config_digest = EXCLUDED.config_digest, \
             updated_at = now() \
         RETURNING id, repository_id, digest",
    )
    .bind(repository_id)
    .bind(&manifest.digest)
    .bind(&manifest.media_type)
    .bind(&manifest.artifact_type)
    .bind(&manifest.subject_digest)
    .bind(&manifest.raw)
    .bind(manifest.size_bytes)
    .bind(&manifest.config_digest)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| internal("manifest upsert", e))?;
    let (manifest_id, _, digest) = row;

    for tag in tags {
        sqlx::query(
            "INSERT INTO content_tags (repository_id, package_id, tag, manifest_id) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (package_id, tag) DO UPDATE SET manifest_id = EXCLUDED.manifest_id",
        )
        .bind(repository_id)
        .bind(package_id)
        .bind(tag)
        .bind(manifest_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal("manifest tag", e))?;
    }

    tx.commit().await.map_err(|e| internal("manifest commit", e))?;
    Ok((manifest_id, repository_id, digest))
}

/// Resolve a manifest by digest reference or tag (`resolveContentManifest`):
/// sha-prefixed references check tagged first then require a live version pin;
/// anything else resolves as a tag.
pub async fn resolve_content_manifest(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
    reference: &str,
) -> DataResult<Option<db::ContentManifestRow>> {
    if reference.starts_with(hooti_core::SHA256_PREFIX) {
        let tagged: Option<db::ContentManifestRow> = sqlx::query_as(
            "SELECT cm.* FROM content_tags ct \
             INNER JOIN content_manifests cm ON cm.id = ct.manifest_id \
             WHERE ct.package_id = $1 AND cm.digest = $2 LIMIT 1",
        )
        .bind(package_id)
        .bind(reference)
        .fetch_optional(db.pool())
        .await
        .map_err(|e| internal("resolve tagged", e))?;
        if tagged.is_some() {
            return Ok(tagged);
        }

        let pinned: Option<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT id FROM package_versions WHERE package_id = $1 AND version = $2 \
             AND deleted_at IS NULL LIMIT 1",
        )
        .bind(package_id)
        .bind(reference)
        .fetch_optional(db.pool())
        .await
        .map_err(|e| internal("resolve pin", e))?;
        if pinned.is_none() {
            return Ok(None);
        }

        let manifest: Option<db::ContentManifestRow> = sqlx::query_as(
            "SELECT * FROM content_manifests WHERE repository_id = $1 AND digest = $2 LIMIT 1",
        )
        .bind(repository_id)
        .bind(reference)
        .fetch_optional(db.pool())
        .await
        .map_err(|e| internal("resolve digest", e))?;
        return Ok(manifest);
    }

    let tagged: Option<db::ContentManifestRow> = sqlx::query_as(
        "SELECT cm.* FROM content_tags ct \
         INNER JOIN content_manifests cm ON cm.id = ct.manifest_id \
         WHERE ct.package_id = $1 AND ct.tag = $2 LIMIT 1",
    )
    .bind(package_id)
    .bind(reference)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("resolve tag", e))?;
    Ok(tagged)
}

/// Remove every tag pointing at a manifest (`deleteContentTagsForManifest`).
pub async fn delete_content_tags_for_manifest(
    db: &Db,
    package_id: uuid::Uuid,
    manifest_id: uuid::Uuid,
) -> DataResult<()> {
    sqlx::query("DELETE FROM content_tags WHERE package_id = $1 AND manifest_id = $2")
        .bind(package_id)
        .bind(manifest_id)
        .execute(db.pool())
        .await
        .map_err(|e| internal("tags delete", e))?;
    Ok(())
}

/// Soft-delete every live version of a package whose single-encoded metadata
/// carries `digest`/`blobDigest`, refunding artifact quota and refreshing the
/// package's `latest_version` denormalization
/// (`markContentPackageVersionsDeletedByDigest` + latest-version upkeep).
pub async fn mark_package_versions_deleted_by_digest(
    db: &Db,
    org_id: uuid::Uuid,
    package_id: uuid::Uuid,
    digest: &str,
) -> DataResult<u64> {
    use crate::governance::quota::adjust_artifacts_used_tx;
    let mut tx = db.pool().begin().await.map_err(|e| internal("mark deleted tx", e))?;
    let deleted_ids: Vec<(uuid::Uuid,)> = sqlx::query_as(
        "UPDATE package_versions pv SET deleted_at = now(), updated_at = now() \
         WHERE pv.package_id = $1 AND pv.deleted_at IS NULL \
         AND ((pv.metadata ->> 'digest') = $2 OR (pv.metadata ->> 'blobDigest') = $2) \
         RETURNING pv.id",
    )
    .bind(package_id)
    .bind(digest)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| internal("mark deleted update", e))?;
    if !deleted_ids.is_empty() {
        adjust_artifacts_used_tx(&mut *tx, org_id, -(deleted_ids.len() as i64)).await?;
    }

    // Keep packages.latest_version coherent with the soft deletion: recompute
    // from the surviving live rows (same rule as the retention sweep).
    sqlx::query(
        "UPDATE packages p SET latest_version = latest.version, updated_at = now() \
         FROM (SELECT DISTINCT ON (pv.package_id) pv.package_id, pv.version \
               FROM package_versions pv WHERE pv.package_id = $1 AND pv.deleted_at IS NULL \
               ORDER BY pv.package_id, pv.created_at DESC, pv.id DESC) latest \
         WHERE p.id = latest.package_id",
    )
    .bind(package_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal("mark deleted latest", e))?;

    tx.commit().await.map_err(|e| internal("mark deleted commit", e))?;
    Ok(deleted_ids.len() as u64)
}

/// Delete a manifest only when no tag or live version still references it
/// (`deleteContentManifestIfUnassociated`). The association re-check runs
/// INSIDE the (repo, digest) advisory lock so it cannot race a concurrent push.
pub async fn delete_content_manifest_if_unassociated(
    db: &Db,
    repository_id: uuid::Uuid,
    manifest_id: uuid::Uuid,
    digest: &str,
) -> DataResult<bool> {
    let mut tx = db.pool().begin().await.map_err(|e| internal("unassociated tx", e))?;
    lock_digest_tx(&mut tx, &manifest_lock_key(repository_id, digest)).await?;

    let tag: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT id FROM content_tags WHERE manifest_id = $1 LIMIT 1")
            .bind(manifest_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| internal("unassociated tag", e))?;
    if tag.is_some() {
        return Ok(false);
    }

    let version: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT pv.id FROM package_versions pv \
         INNER JOIN packages p ON p.id = pv.package_id \
         WHERE p.repository_id = $1 AND pv.deleted_at IS NULL \
         AND ((pv.metadata ->> 'digest') = $2 OR (pv.metadata ->> 'blobDigest') = $2) LIMIT 1",
    )
    .bind(repository_id)
    .bind(digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("unassociated version", e))?;
    if version.is_some() {
        return Ok(false);
    }

    let deleted: Option<(uuid::Uuid,)> = sqlx::query_as(
        "DELETE FROM content_manifests WHERE repository_id = $1 AND digest = $2 RETURNING id",
    )
    .bind(repository_id)
    .bind(digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| internal("unassociated delete", e))?;
    tx.commit().await.map_err(|e| internal("unassociated commit", e))?;
    Ok(deleted.is_some())
}

/// Delete a single content tag (`deleteContentTag`); true when a row went away.
pub async fn delete_content_tag(db: &Db, package_id: uuid::Uuid, tag: &str) -> DataResult<bool> {
    let deleted: Option<(uuid::Uuid,)> =
        sqlx::query_as("DELETE FROM content_tags WHERE package_id = $1 AND tag = $2 RETURNING id")
            .bind(package_id)
            .bind(tag)
            .fetch_optional(db.pool())
            .await
            .map_err(|e| internal("tag delete", e))?;
    Ok(deleted.is_some())
}

/// Raw `{ digest, raw }` projection for live manifests of a package
/// (`listLiveContentManifestsForPackage`): union of tagged manifests and the
/// manifests matching live versions' single-encoded metadata digests.
pub async fn list_live_content_manifests_for_package(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: uuid::Uuid,
) -> DataResult<Vec<(String, String)>> {
    let tagged: Vec<(String,)> = sqlx::query_as(
        "SELECT cm.digest FROM content_tags ct \
         INNER JOIN content_manifests cm ON cm.id = ct.manifest_id \
         WHERE ct.package_id = $1",
    )
    .bind(package_id)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("live manifests tags", e))?;

    let version_rows: Vec<(serde_json::Value,)> = sqlx::query_as(
        "SELECT metadata FROM package_versions WHERE package_id = $1 AND deleted_at IS NULL",
    )
    .bind(package_id)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("live manifests versions", e))?;

    let mut digests = std::collections::BTreeSet::new();
    for (d,) in tagged {
        digests.insert(d);
    }
    for (metadata,) in &version_rows {
        if let Some(d) = package_version_metadata_digest(metadata) {
            digests.insert(d);
        }
    }
    if digests.is_empty() {
        return Ok(vec![]);
    }

    let list: Vec<String> = digests.into_iter().collect();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT digest, raw FROM content_manifests WHERE repository_id = $1 AND digest = ANY($2)",
    )
    .bind(repository_id)
    .bind(&list)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("live manifests fetch", e))?;
    Ok(rows)
}

/// Tag listing page with `last`-continuation (`listContentTags`).
pub async fn list_content_tags(
    db: &Db,
    package_id: uuid::Uuid,
    last: Option<&str>,
    page_size: Option<i64>,
) -> DataResult<(Vec<String>, bool)> {
    let rows: Vec<String> = match (last, page_size) {
        (_, Some(size)) => sqlx::query_scalar::<_, String>(
            "SELECT tag FROM content_tags WHERE package_id = $1 \
                 AND ($2::text IS NULL OR tag > $2) ORDER BY tag ASC LIMIT $3",
        )
        .bind(package_id)
        .bind(last)
        .bind(size + 1)
        .fetch_all(db.pool())
        .await
        .map_err(|e| internal("tags page", e))?,
        (_, None) => sqlx::query_scalar::<_, String>(
            "SELECT tag FROM content_tags WHERE package_id = $1 \
                 AND ($2::text IS NULL OR tag > $2) ORDER BY tag ASC",
        )
        .bind(package_id)
        .bind(last)
        .fetch_all(db.pool())
        .await
        .map_err(|e| internal("tags all", e))?,
    };
    let truncated = page_size.is_some_and(|size| rows.len() > size as usize);
    let page_len = page_size.map_or(rows.len(), |size| rows.len().min(size as usize));
    Ok((rows.into_iter().take(page_len).collect(), truncated))
}

/// Referrers listing via subject digest indexing
/// (`listContentSubjectManifests`).
pub async fn list_content_subject_manifests(
    db: &Db,
    repository_id: uuid::Uuid,
    subject_digest: &str,
) -> DataResult<Vec<db::ContentManifestRow>> {
    sqlx::query_as(
        "SELECT * FROM content_manifests WHERE repository_id = $1 AND subject_digest = $2",
    )
    .bind(repository_id)
    .bind(subject_digest)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("subject manifests", e))
}

/// Load exact raw bytes for a repo-scoped manifest digest
/// (`loadContentAddressableManifestRaw`).
pub async fn load_content_addressable_manifest_raw(
    db: &Db,
    repository_id: uuid::Uuid,
    digest: &str,
) -> DataResult<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT raw FROM content_manifests WHERE repository_id = $1 AND digest = $2 LIMIT 1",
    )
    .bind(repository_id)
    .bind(digest)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("manifest raw", e))?;
    Ok(row.map(|(raw,)| raw))
}
