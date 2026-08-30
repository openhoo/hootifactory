//! The concrete `REGISTRY_DATA_V1` + `REGISTRY_CONTENT_V1` implementation —
//! port of `createRegistryDataService` (`runtime/data-service.ts`) and the
//! `contentStore` namespace (`content/manifest-store.ts`).
//!
//! One request-scoped [`DataService`] captures (org, repo, storage, principal)
//! and implements both frozen traits; SQL semantics are ported from
//! `packages/{queries,versions}.ts`, `assets/assets.ts`, `content/*`,
//! `repositories/{packages,upstreams}.ts`. `package_versions.metadata` is
//! SINGLE-encoded jsonb — reads select the column directly.

use std::sync::Arc;

use bytes::Bytes;
use db::Db;
use hooti_core::Errors;
use types::Principal;

use registry::{
    AssetSummary, AssetUpsertInput, AssetWriteInput, BlobPut, BlobRefInfo, ChunkedCompletion,
    CommitOutcome, CommitVersionBlobInput, DataError, EnqueueScanInput as SeamEnqueueScanInput,
    EnsuredBlobRef, FindOrCreatePackageInput, ListVersionsOpts, ManifestHandle, ManifestRawRecord,
    ManifestRecord, PackageHandle, PackageName, PackageRow, PackageSearchResult, PatchDecision,
    PatchVersionRow, Publisher, RegistryData, ResolvedRepo as SeamRepo, ScanTag, SearchVersion,
    ServeBlobDirective, ServeBlobRefKey, StagedBlobStat, StoreBlobStreamWithRefInput,
    StoreBlobWithRefInput, StoredBlob, TagEntry, TagReplacement,
    UploadSession as SeamUploadSession, UploadSessionCreate, UpsertVersionBlobInput,
    UpsertVersionBlobOutcome, Upstream, VersionDigest, VersionFingerprint, VersionRow,
    VersionWriteInput,
};
use storage::BlobStore;

use crate::content::artifacts::{are_all_artifacts_blocked, build_blob_response};
use crate::content::blobs;
use crate::content::manifest_store as manifests;
use crate::content::upload_sessions as sessions;
use crate::governance::quota::{
    adjust_artifacts_used_tx, adjust_storage_used_tx, assert_artifact_quota_row_allows,
    assert_storage_quota_row_allows, lock_org_quota_tx, org_already_references_digest_tx,
};
use crate::repositories::packages as repo_packages;
use crate::repositories::upstreams::load_upstream;
use crate::runtime::request_context::PlatformServices;
use crate::runtime::scan_outbox::record_artifact_scan_outbox_tx;

fn internal(context: &'static str, err: impl std::fmt::Display) -> DataError {
    tracing::error!(context, error = %err, "data-service failure");
    hooti_core::RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("{context} failed"),
    )
}

// ---- row mapping ------------------------------------------------------------

fn map_package(r: db::PackageRow) -> PackageRow {
    PackageRow {
        id: r.id.to_string(),
        org_id: r.org_id.to_string(),
        repository_id: r.repository_id.to_string(),
        name: r.name,
        namespace: r.namespace,
        metadata: r.metadata,
        latest_version: r.latest_version,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

fn map_version(r: db::PackageVersionRow) -> VersionRow {
    VersionRow {
        id: r.id.to_string(),
        org_id: r.org_id.to_string(),
        package_id: r.package_id.to_string(),
        version: r.version,
        // Single-encoded jsonb baseline: select the column directly.
        metadata: r.metadata,
        size_bytes: r.size_bytes,
        published_by_user_id: r.published_by_user_id.map(|u| u.to_string()),
        published_by_token_id: r.published_by_token_id.map(|u| u.to_string()),
        deleted_at: r.deleted_at,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

fn uuid_or(s: &str) -> Result<uuid::Uuid, DataError> {
    uuid::Uuid::parse_str(s).map_err(|_| Errors::name_invalid(None))
}

/// Typed query over placeholder-only dynamic SQL (VALUES lists / ORDER BY
/// fragments built from constants — no external text is ever interpolated).
fn dyn_query_as<T>(
    sql: String,
) -> sqlx::query::QueryAs<'static, sqlx::Postgres, T, sqlx::postgres::PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow>,
{
    sqlx::query_as::<_, T>(sqlx::AssertSqlSafe(sql))
}

fn handle_ids(pkg: &PackageHandle) -> Result<(uuid::Uuid, uuid::Uuid, uuid::Uuid), DataError> {
    Ok((uuid_or(&pkg.id)?, uuid_or(&pkg.org_id)?, uuid_or(&pkg.repository_id)?))
}

/// Publisher identity from the request principal (`publisherOf`): user →
/// user id; token → owner + token id; anonymous/system → NULLs.
fn publisher_of(principal: &Principal) -> (Option<uuid::Uuid>, Option<uuid::Uuid>) {
    match principal {
        Principal::User { user_id, .. } => (Some(*user_id), None),
        Principal::Token(t) => (
            t.owner_user_id.as_deref().and_then(|s| uuid::Uuid::parse_str(s).ok()),
            Some(&t.token_id).and_then(|s| uuid::Uuid::parse_str(s).ok()),
        ),
        _ => (None, None),
    }
}

struct AssetDefaults<'a> {
    role: &'a str,
    scope: &'a str,
    media_type: Option<&'a str>,
    package: Option<PackageHandle>,
    package_version_id: Option<String>,
    scan: Option<ScanTag>,
}

fn asset_with_defaults(
    asset: AssetWriteInput,
    stored: &StoredBlob,
    defaults: AssetDefaults<'_>,
) -> AssetUpsertInput {
    AssetUpsertInput {
        digest: stored.digest.clone(),
        role: if asset.role.is_empty() { defaults.role.to_owned() } else { asset.role },
        package: defaults.package.or(asset.package),
        package_version_id: defaults.package_version_id,
        scope: Some(asset.scope.unwrap_or_else(|| defaults.scope.to_owned())),
        path: asset.path,
        media_type: asset.media_type.or_else(|| defaults.media_type.map(str::to_owned)),
        size_bytes: Some(asset.size_bytes.unwrap_or(stored.size)),
        metadata: asset.metadata,
        scan: defaults.scan,
    }
}

type DataTx = sqlx::Transaction<'static, sqlx::Postgres>;
type PublisherIds = (Option<uuid::Uuid>, Option<uuid::Uuid>);

async fn replaced_blob_ref_refund(
    tx: &mut DataTx,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    input: &UpsertVersionBlobInput,
    previous_digest: Option<&str>,
) -> Result<i64, DataError> {
    let Some(previous_digest) = previous_digest else { return Ok(0) };
    let old_blob: Option<(i64,)> =
        sqlx::query_as("SELECT size_bytes FROM blobs WHERE digest = $1 LIMIT 1")
            .bind(previous_digest)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| internal("old blob", e))?;
    let deleted = sqlx::query(
        "DELETE FROM blob_refs WHERE digest = $1 AND kind = $2 AND repository_id = $3 \
         AND scope = $4",
    )
    .bind(previous_digest)
    .bind(&input.blob.kind)
    .bind(repository_id)
    .bind(&input.blob.scope)
    .execute(&mut **tx)
    .await
    .map_err(|e| internal("old ref delete", e))?;
    if deleted.rows_affected() == 0 {
        return Ok(0);
    }
    let Some((size,)) = old_blob else { return Ok(0) };
    let still_referenced =
        org_already_references_digest_tx(&mut **tx, org_id, previous_digest).await?;
    Ok(if still_referenced { 0 } else { size })
}

async fn version_requires_artifact_charge(
    tx: &mut DataTx,
    package_id: uuid::Uuid,
    version: &str,
) -> Result<bool, DataError> {
    let existing: Option<(uuid::Uuid, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT id, deleted_at FROM package_versions \
         WHERE package_id = $1 AND version = $2 FOR UPDATE",
    )
    .bind(package_id)
    .bind(version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| internal("blobver probe", e))?;
    Ok(existing.as_ref().is_none_or(|(_, deleted_at)| deleted_at.is_some()))
}

async fn upsert_blob_version_row(
    tx: &mut DataTx,
    org_id: uuid::Uuid,
    package_id: uuid::Uuid,
    input: &UpsertVersionBlobInput,
    publisher: PublisherIds,
) -> Result<uuid::Uuid, DataError> {
    let (version_id,): (uuid::Uuid,) = dyn_query_as(format!(
        "INSERT INTO package_versions (org_id, package_id, version, metadata, size_bytes, \
             published_by_user_id, published_by_token_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) {VERSION_CONFLICT_UPDATE_SQL} RETURNING id"
    ))
    .bind(org_id)
    .bind(package_id)
    .bind(&input.version)
    .bind(&input.metadata)
    .bind(input.size_bytes)
    .bind(publisher.0)
    .bind(publisher.1)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| internal("blobver insert", e))?;
    Ok(version_id)
}

async fn record_blob_version_scan(
    tx: &mut DataTx,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    input: &UpsertVersionBlobInput,
    digest: &str,
) -> Result<(), DataError> {
    let Some(scan) = &input.scan else { return Ok(()) };
    record_artifact_scan_outbox_tx(
        tx,
        org_id,
        repository_id,
        &SeamEnqueueScanInput {
            digest: digest.to_owned(),
            name: scan.name.clone(),
            version: scan.version.clone(),
            media_type: scan.media_type.clone(),
        },
        None,
    )
    .await
    .map(|_| ())
}

fn blob_version_asset(
    input: &UpsertVersionBlobInput,
    stored: &StoredBlob,
    version_id: uuid::Uuid,
) -> Option<AssetUpsertInput> {
    input.blob.asset.clone().map(|asset| {
        asset_with_defaults(
            asset,
            stored,
            AssetDefaults {
                role: &input.blob.kind,
                scope: &input.blob.scope,
                media_type: input.blob.media_type.as_deref(),
                package: Some(input.package.clone()),
                package_version_id: Some(version_id.to_string()),
                scan: None,
            },
        )
    })
}

const VERSION_CONFLICT_UPDATE_SQL: &str = "ON CONFLICT (package_id, version) DO UPDATE SET \
     metadata = EXCLUDED.metadata, size_bytes = EXCLUDED.size_bytes, \
     deleted_at = NULL, updated_at = now()";

// ---- service ----------------------------------------------------------------

/// Request-scoped registry data service implementing BOTH frozen seams.
pub struct DataService {
    db: Db,
    storage: Arc<dyn BlobStore>,
    repo_org_id: uuid::Uuid,
    repo_id: uuid::Uuid,
    seam_repo: SeamRepo,
    principal: Arc<Principal>,
    scanner_enabled: bool,
    gc_grace_seconds: i64,
}

impl DataService {
    /// Build from platform handles. Fails when the resolved repo ids cannot be
    /// parsed (a programming error upstream, surfaced as NAME_INVALID).
    pub fn new(
        services: &PlatformServices,
        repo: SeamRepo,
        principal: Arc<Principal>,
    ) -> Result<Self, DataError> {
        let gc_grace_seconds = 60 * 60 * 24 * 7; // BLOB_GC_GRACE_SECONDS default week
        Ok(Self {
            db: services.db.clone(),
            storage: services.storage.clone(),
            repo_org_id: uuid_or(&repo.org_id)?,
            repo_id: uuid_or(&repo.id)?,
            seam_repo: repo,
            principal,
            scanner_enabled: services.scanner_enabled,
            gc_grace_seconds,
        })
    }

    fn pkg_row(&self, pkg: &PackageHandle) -> Result<uuid::Uuid, DataError> {
        let (id, org, rep) = handle_ids(pkg)?;
        if org != self.repo_org_id || rep != self.repo_id {
            return Err(hooti_core::RegistryError::new(
                http::StatusCode::INTERNAL_SERVER_ERROR,
                hooti_core::RegistryErrorCode::Unsupported,
                "registry package handle does not belong to this repository",
            ));
        }
        Ok(id)
    }

    async fn serve_directive_response(
        &self,
        directive: ServeBlobDirective,
    ) -> Result<registry::RegistryResponse, DataError> {
        // Block check ALWAYS runs before the 304 short-circuit (TS contract).
        let ServeBlobDirective {
            digest,
            content_type,
            download_filename,
            byte_range,
            extra_headers,
            blocked_response,
            not_modified_response,
        } = directive;
        let blocked = are_all_artifacts_blocked(
            &self.db,
            self.repo_org_id,
            self.repo_id,
            &self.seam_repo.name,
            std::slice::from_ref(&digest),
        )
        .await?;
        if blocked {
            return Ok(blocked_response);
        }
        if let Some(not_modified) = not_modified_response {
            return Ok(not_modified);
        }
        let rebuilt = ServeBlobDirective {
            digest,
            content_type,
            download_filename,
            byte_range,
            extra_headers,
            blocked_response,
            not_modified_response: None,
        };
        build_blob_response(self.storage.as_ref(), rebuilt, "private, max-age=31536000, immutable")
            .await
    }

    async fn commit_package_version_blob(
        &self,
        input: &UpsertVersionBlobInput,
        package_id: uuid::Uuid,
        put: &BlobPut,
        cas_key: &str,
        previous_digest: Option<&str>,
        publisher: PublisherIds,
    ) -> Result<UpsertVersionBlobOutcome, DataError> {
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("blobver tx", e))?;
        let digests = previous_digest
            .map(str::to_owned)
            .into_iter()
            .chain(std::iter::once(put.digest.clone()))
            .collect::<Vec<_>>();
        blobs::lock_digests_tx(&mut tx, &digests).await?;
        if self.storage.stat(cas_key).await.map_err(|e| internal("stat", e))?.is_none() {
            return Err(Errors::blob_unknown(Some(serde_json::json!({ "digest": put.digest }))));
        }

        let quota = lock_org_quota_tx(&mut *tx, self.repo_org_id).await?;
        let charge_artifact =
            version_requires_artifact_charge(&mut tx, package_id, &input.version).await?;
        if charge_artifact {
            assert_artifact_quota_row_allows(quota, 1)?;
        }
        let old_refund = replaced_blob_ref_refund(
            &mut tx,
            self.repo_org_id,
            self.repo_id,
            input,
            previous_digest,
        )
        .await?;
        let charge_org =
            !org_already_references_digest_tx(&mut *tx, self.repo_org_id, &put.digest).await?;
        blobs::ensure_active_blob_tx(&mut tx, put, input.blob.media_type.as_deref()).await?;
        let ref_key = ServeBlobRefKey {
            digest: put.digest.clone(),
            kind: input.blob.kind.clone(),
            scope: input.blob.scope.clone(),
        };
        let (ref_id, ref_created) =
            blobs::insert_blob_ref_tx(&mut tx, self.repo_id, &ref_key).await?;
        let net_delta = i64::from(ref_created) * i64::from(charge_org) * put.size - old_refund;
        if net_delta > 0 {
            assert_storage_quota_row_allows(quota, net_delta)?;
        }
        if ref_created {
            blobs::increment_blob_ref_count_tx(&mut tx, &put.digest).await?;
        }
        if net_delta != 0 {
            adjust_storage_used_tx(&mut *tx, self.repo_org_id, net_delta).await?;
        }

        let version_id =
            upsert_blob_version_row(&mut tx, self.repo_org_id, package_id, input, publisher)
                .await?;
        if charge_artifact {
            adjust_artifacts_used_tx(&mut *tx, self.repo_org_id, 1).await?;
        }
        if self.scanner_enabled {
            record_blob_version_scan(&mut tx, self.repo_org_id, self.repo_id, input, &put.digest)
                .await?;
        }
        let stored = StoredBlob {
            digest: put.digest.clone(),
            size: put.size,
            deduped: put.deduped,
            ref_created,
            blob_ref_id: ref_id.to_string(),
        };
        if let Some(asset) = blob_version_asset(input, &stored, version_id) {
            upsert_asset_tx(&mut tx, self.repo_org_id, self.repo_id, &asset).await?;
        }
        tx.commit().await.map_err(|e| internal("blobver commit", e))?;
        Ok(UpsertVersionBlobOutcome { stored, version_id: version_id.to_string() })
    }
}

impl std::fmt::Debug for DataService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataService")
            .field("repo", &self.seam_repo)
            .field("scanner_enabled", &self.scanner_enabled)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl RegistryData for DataService {
    // ---- packages ----------------------------------------------------------

    async fn find_package_by_name(
        &self,
        org_id: &str,
        repository_id: &str,
        name: &str,
    ) -> Result<Option<PackageRow>, DataError> {
        let _org = uuid_or(org_id)?;
        let rep = uuid_or(repository_id)?;
        repo_packages::find_package_by_name(&self.db, rep, name).await.map(|o| o.map(map_package))
    }

    async fn find_or_create_package(
        &self,
        input: &FindOrCreatePackageInput,
    ) -> Result<PackageRow, DataError> {
        repo_packages::find_or_create_package(
            &self.db,
            self.repo_org_id,
            self.repo_id,
            &input.name,
            input.namespace.as_deref(),
        )
        .await
        .map(map_package)
    }

    async fn list_package_names(
        &self,
        repository_id: &str,
        query: Option<&str>,
        limit: Option<i64>,
        offset: i64,
    ) -> Result<Vec<PackageName>, DataError> {
        let rep = uuid_or(repository_id)?;
        // Base query listRepositoryPackageNames ordered by name, widened with
        // ILIKE search/pagination for index pages.
        let pattern = query.map(|text| {
            format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
        });
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM packages WHERE repository_id = $1 \
             AND ($2::text IS NULL OR name ILIKE $2 ESCAPE '\\') \
             ORDER BY name ASC LIMIT $3 OFFSET $4",
        )
        .bind(rep)
        .bind(pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("package names", e))?;
        Ok(rows.into_iter().map(|(name,)| PackageName { name }).collect())
    }

    async fn list_packages(&self, repository_id: &str) -> Result<Vec<PackageHandle>, DataError> {
        let rep = uuid_or(repository_id)?;
        let rows: Vec<(uuid::Uuid, uuid::Uuid, uuid::Uuid, String)> = sqlx::query_as(
            "SELECT id, org_id, repository_id, name FROM packages WHERE repository_id = $1 ORDER BY name",
        )
        .bind(rep)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("packages list", e))?;
        Ok(rows
            .into_iter()
            .map(|(id, org_id, repository_id, name)| PackageHandle {
                id: id.to_string(),
                org_id: org_id.to_string(),
                repository_id: repository_id.to_string(),
                name,
            })
            .collect())
    }

    async fn search_packages(
        &self,
        repository_id: &str,
        text: &str,
        from: i64,
        size: i64,
    ) -> Result<PackageSearchResult, DataError> {
        let rep = uuid_or(repository_id)?;
        let pattern = (!text.is_empty()).then(|| {
            format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
        });
        let rows: Vec<(uuid::Uuid, uuid::Uuid, uuid::Uuid, String, i64)> = sqlx::query_as(
            "SELECT id, org_id, repository_id, name, count(*) OVER () AS total FROM packages \
             WHERE repository_id = $1 AND ($2::text IS NULL OR name ILIKE $2 ESCAPE '\\') \
             ORDER BY name ASC, id ASC LIMIT $3 OFFSET $4",
        )
        .bind(rep)
        .bind(pattern.clone())
        .bind(size)
        .bind(from)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("package search", e))?;
        if !rows.is_empty() {
            let total = rows[0].4;
            return Ok(PackageSearchResult {
                packages: rows
                    .into_iter()
                    .map(|(id, org_id, repository_id, name, _)| PackageHandle {
                        id: id.to_string(),
                        org_id: org_id.to_string(),
                        repository_id: repository_id.to_string(),
                        name,
                    })
                    .collect(),
                total,
            });
        }
        // Empty page still reports the filtered total.
        let total: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM packages WHERE repository_id = $1 \
             AND ($2::text IS NULL OR name ILIKE $2 ESCAPE '\\')",
        )
        .bind(rep)
        .bind(pattern)
        .fetch_one(self.db.pool())
        .await
        .map_err(|e| internal("package search total", e))?;
        Ok(PackageSearchResult { packages: vec![], total: total.0 })
    }

    // ---- versions ----------------------------------------------------------

    async fn find_version(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<Option<VersionRow>, DataError> {
        let pid = self.pkg_row(package)?;
        repo_packages::find_version(&self.db, pid, version).await.map(|o| o.map(map_version))
    }

    async fn find_live_version(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<Option<VersionRow>, DataError> {
        let pid = self.pkg_row(package)?;
        repo_packages::find_live_version(&self.db, pid, version).await.map(|o| o.map(map_version))
    }

    async fn version_exists(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<bool, DataError> {
        let pid = self.pkg_row(package)?;
        let row: Option<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT id FROM package_versions WHERE package_id = $1 AND version = $2 LIMIT 1",
        )
        .bind(pid)
        .bind(version)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| internal("version exists", e))?;
        Ok(row.is_some())
    }

    async fn list_version_names(&self, package: &PackageHandle) -> Result<Vec<String>, DataError> {
        let pid = self.pkg_row(package)?;
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT version FROM package_versions WHERE package_id = $1")
                .bind(pid)
                .fetch_all(self.db.pool())
                .await
                .map_err(|e| internal("version names", e))?;
        Ok(rows.into_iter().map(|(v,)| v).collect())
    }

    async fn list_live_versions(
        &self,
        package: &PackageHandle,
        opts: ListVersionsOpts,
    ) -> Result<Vec<VersionRow>, DataError> {
        let pid = self.pkg_row(package)?;
        // Deterministic TOTAL order (created_at + id tiebreak) so serialized
        // metadata is byte-stable across requests (TS comment preserved).
        let order = if opts.order_created_desc {
            "ORDER BY created_at DESC, id DESC"
        } else {
            "ORDER BY created_at ASC, id ASC"
        };
        let limit_clause = opts.limit.map(|l| format!(" LIMIT {l}")).unwrap_or_default();
        let rows: Vec<db::PackageVersionRow> = dyn_query_as(format!(
            "SELECT * FROM package_versions WHERE package_id = $1 AND deleted_at IS NULL \
             {order}{limit_clause}"
        ))
        .bind(pid)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("live versions", e))?;
        Ok(rows.into_iter().map(map_version).collect())
    }

    async fn list_live_versions_for_packages(
        &self,
        packages: &[PackageHandle],
        order_created_desc: bool,
    ) -> Result<std::collections::BTreeMap<String, Vec<VersionRow>>, DataError> {
        let mut out = std::collections::BTreeMap::new();
        for p in packages {
            out.insert(p.id.clone(), Vec::new());
        }
        if packages.is_empty() {
            return Ok(out);
        }
        let ids: Vec<uuid::Uuid> =
            packages.iter().map(|p| uuid_or(&p.id)).collect::<Result<_, _>>()?;
        let order = if order_created_desc {
            "ORDER BY package_id ASC, created_at DESC, id DESC"
        } else {
            "ORDER BY package_id ASC, created_at ASC, id ASC"
        };
        let rows: Vec<db::PackageVersionRow> = dyn_query_as(format!(
            "SELECT * FROM package_versions WHERE package_id = ANY($1) AND deleted_at IS NULL {order}"
        ))
        .bind(ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("live versions fan-in", e))?;
        for r in rows {
            if let Some(bucket) = out.get_mut(&r.package_id.to_string()) {
                bucket.push(map_version(r));
            }
        }
        Ok(out)
    }

    async fn list_search_versions_for_packages(
        &self,
        packages: &[PackageHandle],
        preferred: &[(String, String)],
    ) -> Result<std::collections::BTreeMap<String, SearchVersion>, DataError> {
        let mut out = std::collections::BTreeMap::new();
        if packages.is_empty() {
            return Ok(out);
        }

        // Preferred leg: exact (package, version) pairs requested by callers.
        let preferred_pairs: Vec<&(String, String)> = preferred.iter().collect();
        if !preferred_pairs.is_empty() {
            let mut q = String::from("WITH preferred(package_id, version) AS (VALUES ");
            let n = preferred_pairs.len();
            for i in 0..n {
                if i > 0 {
                    q.push_str(", ");
                }
                q.push_str(&format!("(${}, ${})", i * 2 + 1, i * 2 + 2));
            }
            q.push_str(
                ") SELECT pv.package_id, pv.version, pv.metadata, pv.created_at \
                 FROM package_versions pv \
                 INNER JOIN preferred p ON p.package_id = pv.package_id AND p.version = pv.version \
                 WHERE pv.deleted_at IS NULL",
            );
            let mut query = dyn_query_as::<(
                uuid::Uuid,
                String,
                serde_json::Value,
                chrono::DateTime<chrono::Utc>,
            )>(q);
            for (pid, ver) in preferred_pairs {
                query = query.bind(uuid_or(pid)?).bind(ver.clone());
            }
            let rows = query
                .fetch_all(self.db.pool())
                .await
                .map_err(|e| internal("search preferred", e))?;
            for (package_id, version, metadata, created_at) in rows {
                out.insert(
                    package_id.to_string(),
                    SearchVersion {
                        package_id: package_id.to_string(),
                        version,
                        metadata,
                        created_at,
                    },
                );
            }
        }

        // Fallback leg: latest live version per remaining package.
        let missing: Vec<uuid::Uuid> = packages
            .iter()
            .filter(|p| !out.contains_key(&p.id))
            .map(|p| uuid_or(&p.id))
            .collect::<Result<_, _>>()?;
        if missing.is_empty() {
            return Ok(out);
        }
        let fallback: Vec<(uuid::Uuid, String, serde_json::Value, chrono::DateTime<chrono::Utc>)> =
            sqlx::query_as(
                "SELECT DISTINCT ON (pv.package_id) pv.package_id, pv.version, pv.metadata, pv.created_at \
                 FROM package_versions pv WHERE pv.package_id = ANY($1) AND pv.deleted_at IS NULL \
                 ORDER BY pv.package_id, pv.created_at DESC, pv.id DESC",
            )
            .bind(missing)
            .fetch_all(self.db.pool())
            .await
            .map_err(|e| internal("search fallback", e))?;
        for (package_id, version, metadata, created_at) in fallback {
            out.insert(
                package_id.to_string(),
                SearchVersion { package_id: package_id.to_string(), version, metadata, created_at },
            );
        }
        Ok(out)
    }

    async fn list_live_fingerprints(
        &self,
        package: &PackageHandle,
    ) -> Result<Vec<VersionFingerprint>, DataError> {
        let pid = self.pkg_row(package)?;
        let rows: Vec<(String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT version, updated_at FROM package_versions WHERE package_id = $1 \
             AND deleted_at IS NULL ORDER BY version ASC, id ASC",
        )
        .bind(pid)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("fingerprints", e))?;
        Ok(rows
            .into_iter()
            .map(|(version, updated_at)| VersionFingerprint { version, updated_at })
            .collect())
    }

    async fn list_repository_version_metadata(
        &self,
        package: Option<&PackageHandle>,
        live_only: bool,
    ) -> Result<Vec<VersionDigest>, DataError> {
        let scoped = match package {
            Some(p) => Some(uuid_or(&p.id)?),
            None => None,
        };
        let rows: Vec<(uuid::Uuid, String, serde_json::Value, i64, chrono::DateTime<chrono::Utc>)> =
            dyn_query_as(format!(
                "SELECT pv.package_id, pv.version, pv.metadata, pv.size_bytes, pv.created_at \
                 FROM package_versions pv INNER JOIN packages p ON p.id = pv.package_id \
                 WHERE {} {} ORDER BY pv.created_at ASC",
                match scoped {
                    Some(_) => "pv.package_id = $1",
                    None => "p.repository_id = $1",
                },
                if live_only { "AND pv.deleted_at IS NULL" } else { "" }
            ))
            .bind(scoped.unwrap_or(self.repo_id))
            .fetch_all(self.db.pool())
            .await
            .map_err(|e| internal("repo version metadata", e))?;
        Ok(rows
            .into_iter()
            .map(|(package_id, version, metadata, size_bytes, created_at)| VersionDigest {
                id: package_id.to_string(),
                version,
                metadata,
                size_bytes,
                created_at,
            })
            .collect())
    }

    async fn list_live_version_names(
        &self,
        package: &PackageHandle,
        order_created_desc: bool,
    ) -> Result<Vec<String>, DataError> {
        let pid = self.pkg_row(package)?;
        let order = if order_created_desc {
            "ORDER BY created_at DESC, id DESC"
        } else {
            "ORDER BY created_at ASC, id ASC"
        };
        let rows: Vec<(String,)> = dyn_query_as(format!(
            "SELECT version FROM package_versions WHERE package_id = $1 AND deleted_at IS NULL {order}"
        ))
        .bind(pid)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("live names", e))?;
        Ok(rows.into_iter().map(|(v,)| v).collect())
    }

    async fn create_package_version(
        &self,
        input: VersionWriteInput,
    ) -> Result<Option<String>, DataError> {
        let pid = self.pkg_row(&input.package)?;
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("create tx", e))?;
        let quota = lock_org_quota_tx(&mut *tx, self.repo_org_id).await?;

        let publisher = publisher_of(&self.principal);
        let inserted: Option<(uuid::Uuid,)> = dyn_query_as(
            "INSERT INTO package_versions (org_id, package_id, version, metadata, size_bytes, \
                 published_by_user_id, published_by_token_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING RETURNING id"
                .to_string(),
        )
        .bind(self.repo_org_id)
        .bind(pid)
        .bind(&input.version)
        .bind(&input.metadata)
        .bind(input.size_bytes)
        .bind(publisher.0)
        .bind(publisher.1)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| internal("create version", e))?;

        let Some((vid,)) = inserted else {
            return Ok(None);
        };
        assert_artifact_quota_row_allows(quota, 1)?;
        adjust_artifacts_used_tx(&mut *tx, self.repo_org_id, 1).await?;
        tx.commit().await.map_err(|e| internal("create commit", e))?;
        Ok(Some(vid.to_string()))
    }

    async fn upsert_package_version(&self, input: VersionWriteInput) -> Result<String, DataError> {
        let pid = self.pkg_row(&input.package)?;
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("upsert tx", e))?;

        let existing: Option<(uuid::Uuid, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
            "SELECT id, deleted_at FROM package_versions WHERE package_id = $1 AND version = $2 FOR UPDATE",
        )
        .bind(pid)
        .bind(&input.version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| internal("upsert probe", e))?;
        let charge_artifact = existing.as_ref().is_none_or(|(_, d)| d.is_some());
        let quota = lock_org_quota_tx(&mut *tx, self.repo_org_id).await?;
        if charge_artifact {
            assert_artifact_quota_row_allows(quota, 1)?;
        }

        let publisher = publisher_of(&self.principal);
        let (vid,): (uuid::Uuid,) = dyn_query_as(format!(
            "INSERT INTO package_versions (org_id, package_id, version, metadata, size_bytes, \
                 published_by_user_id, published_by_token_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) {VERSION_CONFLICT_UPDATE_SQL} RETURNING id"
        ))
        .bind(self.repo_org_id)
        .bind(pid)
        .bind(&input.version)
        .bind(&input.metadata)
        .bind(input.size_bytes)
        .bind(publisher.0)
        .bind(publisher.1)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| internal("upsert version", e))?;

        if charge_artifact {
            adjust_artifacts_used_tx(&mut *tx, self.repo_org_id, 1).await?;
        }
        tx.commit().await.map_err(|e| internal("upsert commit", e))?;
        Ok(vid.to_string())
    }

    async fn upsert_package_version_with_blob_ref(
        &self,
        input: UpsertVersionBlobInput,
    ) -> Result<UpsertVersionBlobOutcome, DataError> {
        let pid = self.pkg_row(&input.package)?;
        let digest = hooti_core::compute_digest(&input.blob.data).as_str().to_owned();
        let previous_digest_input = input.blob.previous_digest.clone().filter(|d| *d != digest);
        let publisher = publisher_of(&self.principal);

        // CAS put BEFORE the transaction (slow S3 PUT must not idle the tx or
        // pin advisory locks); stat re-check under the lock detects GC races.
        let cas_key = blobs::cas_storage_key(&digest)?;
        let put_result = self
            .storage
            .put_bytes(&cas_key, input.blob.data.clone(), Some(&digest))
            .await
            .map_err(|e| internal("cas put", e))?;
        let put = BlobPut {
            digest: put_result.digest,
            size: put_result.size as i64,
            deduped: put_result.deduped,
        };
        let outcome = self
            .commit_package_version_blob(
                &input,
                pid,
                &put,
                &cas_key,
                previous_digest_input.as_deref(),
                publisher,
            )
            .await;
        match outcome {
            Ok(outcome) => {
                if let Some(previous) = previous_digest_input {
                    blobs::delete_unreferenced_cas_blob(
                        &self.db,
                        self.storage.as_ref(),
                        &previous,
                        self.gc_grace_seconds,
                    )
                    .await;
                }
                Ok(outcome)
            }
            Err(err) => {
                blobs::discard_uncommitted_blob_put(&self.db, self.storage.as_ref(), Some(&put))
                    .await
                    .ok();
                Err(err)
            }
        }
    }

    async fn commit_or_release_blob(
        &self,
        input: CommitVersionBlobInput,
    ) -> Result<CommitOutcome, DataError> {
        let pid = self.pkg_row(&input.package)?;
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("commit tx", e))?;
        let quota = lock_org_quota_tx(&mut *tx, self.repo_org_id).await?;

        let publisher = publisher_of(&self.principal);
        let inserted: Option<(uuid::Uuid,)> = sqlx::query_as(
            "INSERT INTO package_versions (org_id, package_id, version, metadata, size_bytes, \
                 published_by_user_id, published_by_token_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING RETURNING id",
        )
        .bind(self.repo_org_id)
        .bind(pid)
        .bind(&input.version)
        .bind(&input.metadata)
        .bind(input.size_bytes)
        .bind(publisher.0)
        .bind(publisher.1)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| internal("commit insert", e))?;

        let Some((vid,)) = inserted else {
            tx.rollback().await.ok();
            // Conflict: release the just-created blob ref (TS parity).
            if input.stored.ref_created {
                blobs::release_blob_ref(
                    &self.db,
                    self.repo_org_id,
                    self.repo_id,
                    &ServeBlobRefKey {
                        digest: input.stored.digest.clone(),
                        kind: input.kind.clone(),
                        scope: input.scope.clone(),
                    },
                    self.storage.as_ref(),
                    self.gc_grace_seconds,
                )
                .await?;
            }
            return Ok(CommitOutcome::Conflict);
        };

        assert_artifact_quota_row_allows(quota, 1)?;
        adjust_artifacts_used_tx(&mut *tx, self.repo_org_id, 1).await?;
        if let Some(asset) = input.asset {
            let asset = asset_with_defaults(
                asset,
                &input.stored,
                AssetDefaults {
                    role: &input.kind,
                    scope: &input.scope,
                    media_type: input.scan.media_type.as_deref(),
                    package: Some(input.package),
                    package_version_id: Some(vid.to_string()),
                    scan: None,
                },
            );
            upsert_asset_tx(&mut tx, self.repo_org_id, self.repo_id, &asset).await?;
        }
        if self.scanner_enabled {
            record_artifact_scan_outbox_tx(
                &mut tx,
                self.repo_org_id,
                self.repo_id,
                &SeamEnqueueScanInput {
                    digest: input.stored.digest.clone(),
                    name: input.scan.name.clone(),
                    version: input.scan.version.clone(),
                    media_type: input.scan.media_type.clone(),
                },
                None,
            )
            .await?;
        }
        tx.commit().await.map_err(|e| internal("commit commit", e))?;
        Ok(CommitOutcome::Created { version_id: vid.to_string() })
    }

    async fn patch_package_version(
        &self,
        package: &PackageHandle,
        version: &str,
        compute: Box<dyn for<'a> FnOnce(Option<&'a PatchVersionRow>) -> PatchDecision + Send>,
    ) -> Result<serde_json::Value, DataError> {
        let pid = self.pkg_row(package)?;
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("patch tx", e))?;
        let row: Option<(uuid::Uuid, serde_json::Value, Option<chrono::DateTime<chrono::Utc>>)> =
            sqlx::query_as(
                "SELECT id, metadata, deleted_at FROM package_versions \
             WHERE package_id = $1 AND version = $2 FOR UPDATE LIMIT 1",
            )
            .bind(pid)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| internal("patch load", e))?;
        let locked: Option<PatchVersionRow> =
            row.as_ref().map(|(id, metadata, deleted_at)| PatchVersionRow {
                id: id.to_string(),
                metadata: metadata.clone(),
                deleted_at: *deleted_at,
            });
        let decision = compute(locked.as_ref());
        if let Some(update) = &decision.update
            && let Some(r) = &row
        {
            sqlx::query(
                "UPDATE package_versions SET metadata = $2, \
                     size_bytes = COALESCE($3, size_bytes), updated_at = now() WHERE id = $1",
            )
            .bind(r.0)
            .bind(&update.metadata)
            .bind(update.size_bytes)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal("patch update", e))?;
        }
        tx.commit().await.map_err(|e| internal("patch commit", e))?;
        Ok(decision.result)
    }

    async fn update_version_metadata(
        &self,
        version_id: &str,
        metadata: serde_json::Value,
        size_bytes: Option<i64>,
    ) -> Result<(), DataError> {
        sqlx::query(
            "UPDATE package_versions SET metadata = $2, \
             size_bytes = COALESCE($3, size_bytes), updated_at = now() WHERE id = $1",
        )
        .bind(uuid_or(version_id)?)
        .bind(metadata)
        .bind(size_bytes)
        .execute(self.db.pool())
        .await
        .map_err(|e| internal("metadata update", e))?;
        Ok(())
    }

    async fn list_publishers(&self, package: &PackageHandle) -> Result<Vec<Publisher>, DataError> {
        let pid = self.pkg_row(package)?;
        let rows: Vec<(uuid::Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT u.id, u.username, u.display_name FROM package_versions pv \
             INNER JOIN users u ON u.id = pv.published_by_user_id \
             WHERE pv.package_id = $1 AND pv.deleted_at IS NULL ORDER BY pv.created_at ASC",
        )
        .bind(pid)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("publishers", e))?;
        Ok(rows
            .into_iter()
            .map(|(id, login, name)| Publisher { id: id.to_string(), login, name })
            .collect())
    }

    async fn mark_package_versions_deleted_by_digest(
        &self,
        package: &PackageHandle,
        digest: &str,
    ) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        manifests::mark_package_versions_deleted_by_digest(&self.db, self.repo_org_id, pid, digest)
            .await?;
        Ok(())
    }

    // ---- tags --------------------------------------------------------------

    async fn list_live_tags(&self, package: &PackageHandle) -> Result<Vec<TagEntry>, DataError> {
        let pid = self.pkg_row(package)?;
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT vt.tag, pv.version FROM version_tags vt \
             INNER JOIN package_versions pv ON pv.id = vt.version_id \
             WHERE vt.package_id = $1 AND pv.deleted_at IS NULL ORDER BY vt.tag ASC",
        )
        .bind(pid)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("live tags", e))?;
        Ok(rows.into_iter().map(|(tag, version)| TagEntry { tag, version }).collect())
    }

    async fn list_live_tags_for_packages(
        &self,
        packages: &[PackageHandle],
    ) -> Result<std::collections::BTreeMap<String, Vec<TagEntry>>, DataError> {
        let mut out = std::collections::BTreeMap::new();
        for p in packages {
            out.insert(p.id.clone(), Vec::new());
        }
        if packages.is_empty() {
            return Ok(out);
        }
        let ids: Vec<uuid::Uuid> =
            packages.iter().map(|p| uuid_or(&p.id)).collect::<Result<_, _>>()?;
        let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
            "SELECT vt.package_id, vt.tag, pv.version FROM version_tags vt \
             INNER JOIN package_versions pv ON pv.id = vt.version_id \
             WHERE vt.package_id = ANY($1) AND pv.deleted_at IS NULL ORDER BY vt.package_id, vt.tag",
        )
        .bind(ids)
        .fetch_all(self.db.pool())
        .await
        .map_err(|e| internal("tags fan-in", e))?;
        for (package_id, tag, version) in rows {
            if let Some(bucket) = out.get_mut(&package_id.to_string()) {
                bucket.push(TagEntry { tag, version });
            }
        }
        Ok(out)
    }

    async fn set_tag(
        &self,
        package: &PackageHandle,
        tag: &str,
        version_id: &str,
    ) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        let vid = uuid_or(version_id)?;
        sqlx::query(
            "INSERT INTO version_tags (package_id, tag, version_id) VALUES ($1, $2, $3) \
             ON CONFLICT (package_id, tag) DO UPDATE SET version_id = EXCLUDED.version_id",
        )
        .bind(pid)
        .bind(tag)
        .bind(vid)
        .execute(self.db.pool())
        .await
        .map_err(|e| internal("set tag", e))?;
        Ok(())
    }

    async fn delete_tag(&self, package: &PackageHandle, tag: &str) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        sqlx::query("DELETE FROM version_tags WHERE package_id = $1 AND tag = $2")
            .bind(pid)
            .bind(tag)
            .execute(self.db.pool())
            .await
            .map_err(|e| internal("delete tag", e))?;
        Ok(())
    }

    async fn replace_tags(
        &self,
        package: &PackageHandle,
        desired: &[TagReplacement],
    ) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        let mut tx = self.db.pool().begin().await.map_err(|e| internal("replace tags tx", e))?;
        // FOR UPDATE on the packages row serializes concurrent replaceTags
        // callers per package (last-writer-wins stays coherent).
        let locked: Option<(uuid::Uuid,)> =
            sqlx::query_as("SELECT id FROM packages WHERE id = $1 FOR UPDATE")
                .bind(pid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| internal("replace tags lock", e))?;
        // The FOR UPDATE row lock is held until the transaction ends.
        let _ = locked;

        let keep: Vec<&str> = desired.iter().map(|t| t.tag.as_str()).collect();
        if keep.is_empty() {
            sqlx::query("DELETE FROM version_tags WHERE package_id = $1")
                .bind(pid)
                .execute(&mut *tx)
                .await
                .map_err(|e| internal("replace tags prune", e))?;
        } else {
            sqlx::query("DELETE FROM version_tags WHERE package_id = $1 AND tag <> ALL($2)")
                .bind(pid)
                .bind(&keep)
                .execute(&mut *tx)
                .await
                .map_err(|e| internal("replace tags prune", e))?;
        }
        for entry in desired {
            sqlx::query(
                "INSERT INTO version_tags (package_id, tag, version_id) VALUES ($1, $2, $3) \
                 ON CONFLICT (package_id, tag) DO UPDATE SET version_id = EXCLUDED.version_id",
            )
            .bind(pid)
            .bind(&entry.tag)
            .bind(uuid_or(&entry.version_id)?)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal("replace tags upsert", e))?;
        }
        let latest = desired.iter().find(|t| t.tag == "latest").map(|t| t.version.as_str());
        sqlx::query("UPDATE packages SET latest_version = $2, updated_at = now() WHERE id = $1")
            .bind(pid)
            .bind(latest)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal("replace tags latest", e))?;
        tx.commit().await.map_err(|e| internal("replace tags commit", e))?;
        Ok(())
    }

    async fn update_latest_version(
        &self,
        package: &PackageHandle,
        latest_version: Option<&str>,
    ) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        sqlx::query("UPDATE packages SET latest_version = $2, updated_at = now() WHERE id = $1")
            .bind(pid)
            .bind(latest_version)
            .execute(self.db.pool())
            .await
            .map_err(|e| internal("update latest", e))?;
        Ok(())
    }

    // ---- content -----------------------------------------------------------

    async fn is_artifact_blocked(&self, digest: &str) -> Result<bool, DataError> {
        are_all_artifacts_blocked(
            &self.db,
            self.repo_org_id,
            self.repo_id,
            &self.seam_repo.name,
            std::slice::from_ref(&digest.to_owned()),
        )
        .await
    }

    async fn are_all_artifacts_blocked(&self, digests: &[String]) -> Result<bool, DataError> {
        are_all_artifacts_blocked(
            &self.db,
            self.repo_org_id,
            self.repo_id,
            &self.seam_repo.name,
            digests,
        )
        .await
    }

    async fn serve_blob_if_clean(
        &self,
        directive: ServeBlobDirective,
    ) -> Result<registry::RegistryResponse, DataError> {
        self.serve_directive_response(directive).await
    }

    async fn upload_blob_stream(
        &self,
        stream: registry::ByteStream,
        expected_digest: Option<&str>,
    ) -> Result<BlobPut, DataError> {
        blobs::upload_blob_stream(self.storage.as_ref(), stream, expected_digest).await
    }

    async fn discard_uploaded_blob(&self, put: Option<&BlobPut>) -> Result<(), DataError> {
        blobs::discard_uncommitted_blob_put(&self.db, self.storage.as_ref(), put).await
    }

    async fn blob_ref_exists(&self, key: &ServeBlobRefKey) -> Result<bool, DataError> {
        blobs::blob_ref_exists(&self.db, self.repo_id, &key.digest, Some(&key.kind), &key.scope)
            .await
    }

    async fn get_blob_ref(&self, key: &ServeBlobRefKey) -> Result<Option<BlobRefInfo>, DataError> {
        blobs::get_blob_ref_info(&self.db, self.repo_id, key).await
    }

    async fn store_blob_with_ref(
        &self,
        input: StoreBlobWithRefInput,
    ) -> Result<StoredBlob, DataError> {
        let asset = input.asset.clone();
        let stored = blobs::store_blob_with_ref(
            &self.db,
            self.storage.as_ref(),
            self.repo_org_id,
            self.repo_id,
            input.data,
            input.media_type.as_deref(),
            &input.kind,
            &input.scope,
        )
        .await?;
        if let Some(asset) = asset {
            let asset = asset_with_defaults(
                asset,
                &stored,
                AssetDefaults {
                    role: &input.kind,
                    scope: &input.scope,
                    media_type: input.media_type.as_deref(),
                    package: None,
                    package_version_id: None,
                    scan: None,
                },
            );
            upsert_asset_impl(&self.db, self.repo_org_id, self.repo_id, &asset).await?;
        }
        Ok(stored)
    }

    async fn store_blob_stream_with_ref(
        &self,
        input: StoreBlobStreamWithRefInput,
    ) -> Result<StoredBlob, DataError> {
        let asset = input.asset.clone();
        let stored = blobs::store_blob_stream_with_ref(
            &self.db,
            self.storage.as_ref(),
            self.repo_org_id,
            self.repo_id,
            input.stream,
            input.expected_digest.as_deref(),
            input.media_type.as_deref(),
            &input.kind,
            &input.scope,
        )
        .await?;
        if let Some(asset) = asset {
            let asset = asset_with_defaults(
                asset,
                &stored,
                AssetDefaults {
                    role: &input.kind,
                    scope: &input.scope,
                    media_type: input.media_type.as_deref(),
                    package: None,
                    package_version_id: None,
                    scan: None,
                },
            );
            upsert_asset_impl(&self.db, self.repo_org_id, self.repo_id, &asset).await?;
        }
        Ok(stored)
    }

    async fn ensure_blob_ref(&self, key: &ServeBlobRefKey) -> Result<EnsuredBlobRef, DataError> {
        blobs::ensure_blob_ref(&self.db, self.repo_org_id, self.repo_id, key).await
    }

    async fn release_blob_ref(&self, key: &ServeBlobRefKey) -> Result<(), DataError> {
        blobs::release_blob_ref(
            &self.db,
            self.repo_org_id,
            self.repo_id,
            key,
            self.storage.as_ref(),
            self.gc_grace_seconds,
        )
        .await?;
        // Soft-delete assets bound to this released ref (TS releaseBlobRef tail
        // in data-service wraps deleteRegistryAssetRef).
        soft_delete_asset_refs(&self.db, self.repo_id, &key.digest, &key.scope, Some(&key.kind))
            .await
    }

    // ---- staging keys ------------------------------------------------------

    async fn staging_put_key(&self, key: &str, data: Bytes) -> Result<(), DataError> {
        blobs::staging_put_key(self.storage.as_ref(), key, data).await
    }

    async fn staging_put_key_stream(
        &self,
        key: &str,
        stream: registry::ByteStream,
    ) -> Result<(), DataError> {
        blobs::staging_put_key_stream(self.storage.as_ref(), key, stream).await
    }

    async fn staging_read_key(&self, key: &str) -> Result<registry::ByteStream, DataError> {
        blobs::staging_read_key(self.storage.as_ref(), key).await
    }

    async fn staging_bytes_at_key(&self, key: &str) -> Result<Bytes, DataError> {
        blobs::staging_bytes_at_key(self.storage.as_ref(), key).await
    }

    async fn staging_stat_key(&self, key: &str) -> Result<Option<StagedBlobStat>, DataError> {
        blobs::staging_stat_key(self.storage.as_ref(), key).await
    }

    async fn staging_delete_key(&self, key: &str) -> Result<(), DataError> {
        blobs::staging_delete_key(self.storage.as_ref(), key).await
    }

    // ---- upload sessions ---------------------------------------------------

    async fn upload_session_create(&self, input: UploadSessionCreate) -> Result<(), DataError> {
        sessions::create_upload_session(&self.db, self.repo_id, input).await
    }

    async fn upload_session_status(
        &self,
        scope: &str,
        uuid: &str,
    ) -> Result<Option<SeamUploadSession>, DataError> {
        sessions::load_upload_session(&self.db, self.repo_id, scope, uuid).await
    }

    async fn upload_session_resume(
        &self,
        scope: &str,
        uuid: &str,
        next_offset_bytes: i64,
        max_staged_bytes: u64,
        stream: registry::ByteStream,
    ) -> Result<i64, DataError> {
        sessions::upload_session_resume(
            &self.db,
            self.storage.as_ref(),
            self.repo_id,
            self.repo_org_id,
            scope,
            uuid,
            next_offset_bytes,
            max_staged_bytes,
            stream,
        )
        .await
    }

    async fn upload_session_complete_chunked(
        &self,
        scope: &str,
        uuid: &str,
        completion: ChunkedCompletion,
    ) -> Result<Option<StoredBlob>, DataError> {
        sessions::upload_session_complete_chunked(
            &self.db,
            self.storage.as_ref(),
            self.repo_id,
            self.repo_org_id,
            scope,
            uuid,
            completion,
        )
        .await
    }

    async fn upload_session_abort(&self, scope: &str, uuid: &str) -> Result<(), DataError> {
        sessions::mark_upload_session_aborted(&self.db, self.repo_id, scope, uuid).await
    }

    // ---- assets ------------------------------------------------------------

    async fn upsert_asset(&self, input: AssetUpsertInput) -> Result<(), DataError> {
        upsert_asset_impl(&self.db, self.repo_org_id, self.repo_id, &input).await?;
        Ok(())
    }

    async fn find_asset_by_scope(
        &self,
        role: &str,
        scope: &str,
    ) -> Result<Option<AssetSummary>, DataError> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT digest, media_type FROM registry_assets \
             WHERE repository_id = $1 AND role = $2 AND scope = $3 AND deleted_at IS NULL \
             ORDER BY updated_at DESC, id DESC LIMIT 1",
        )
        .bind(self.repo_id)
        .bind(role)
        .bind(scope)
        .fetch_optional(self.db.pool())
        .await
        .map_err(|e| internal("asset by scope", e))?;
        Ok(row.map(|(digest, media_type)| AssetSummary { digest, media_type }))
    }

    async fn soft_delete_assets_for_version(&self, version_id: &str) -> Result<u64, DataError> {
        let result = sqlx::query(
            "UPDATE registry_assets SET deleted_at = now(), updated_at = now() \
             WHERE package_version_id = $1 AND deleted_at IS NULL",
        )
        .bind(uuid_or(version_id)?)
        .execute(self.db.pool())
        .await
        .map_err(|e| internal("asset soft delete", e))?;
        Ok(result.rows_affected())
    }

    // ---- repositories / upstream ------------------------------------------

    async fn resolve_upstream(&self, repository_id: &str) -> Result<Option<Upstream>, DataError> {
        load_upstream(&self.db, uuid_or(repository_id)?).await
    }
}

/// Shared asset upsert body with optional scan-outbox record
/// (`upsertAssetWithOptionalScan`).
async fn upsert_asset_impl(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    input: &AssetUpsertInput,
) -> Result<Option<uuid::Uuid>, DataError> {
    let scan_tag = input.scan.clone();
    let mut tx = db.pool().begin().await.map_err(|e| internal("asset tx", e))?;
    let row = upsert_asset_tx(&mut tx, org_id, repository_id, input).await?;
    if let Some(scan) = scan_tag {
        record_artifact_scan_outbox_tx(
            &mut tx,
            org_id,
            repository_id,
            &SeamEnqueueScanInput {
                digest: input.digest.clone(),
                name: scan.name.clone(),
                version: scan.version.clone(),
                media_type: scan.media_type.clone(),
            },
            None,
        )
        .await?;
    }
    tx.commit().await.map_err(|e| internal("asset commit", e))?;
    Ok(row)
}

/// `upsertRegistryAsset`: unique `(repository_id, role, scope)` conflict
/// target; soft-deleted rows revive on rewrite (`deletedAt: null` in the
/// conflict update).
async fn upsert_asset_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    input: &AssetUpsertInput,
) -> Result<Option<uuid::Uuid>, DataError> {
    let row: Option<(uuid::Uuid,)> = sqlx::query_as(
        "INSERT INTO registry_assets \
             (org_id, repository_id, package_id, package_version_id, blob_ref_id, digest, role, \
              scope, path, media_type, size_bytes, metadata, deleted_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL) \
         ON CONFLICT (repository_id, role, scope) DO UPDATE SET \
             digest = EXCLUDED.digest, package_id = EXCLUDED.package_id, \
             package_version_id = EXCLUDED.package_version_id, blob_ref_id = EXCLUDED.blob_ref_id, \
             path = EXCLUDED.path, media_type = EXCLUDED.media_type, \
             size_bytes = EXCLUDED.size_bytes, metadata = EXCLUDED.metadata, \
             deleted_at = NULL, updated_at = now() \
         RETURNING id",
    )
    .bind(org_id)
    .bind(repository_id)
    .bind(input.package.as_ref().and_then(|p| uuid::Uuid::parse_str(&p.id).ok()))
    .bind(input.package_version_id.as_deref().and_then(|s| uuid::Uuid::parse_str(s).ok()))
    .bind(None::<uuid::Uuid>)
    .bind(&input.digest)
    .bind(&input.role)
    .bind(input.scope.clone().unwrap_or_default())
    .bind(&input.path)
    .bind(&input.media_type)
    .bind(input.size_bytes.unwrap_or(0))
    .bind(input.metadata.clone().unwrap_or_else(|| serde_json::json!({})))
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| internal("asset upsert", e))?;
    Ok(row.map(|(id,)| id))
}

/// Soft-delete asset refs matching (repo, digest, scope[, role])
/// (`deleteRegistryAssetRef`).
pub(crate) async fn soft_delete_asset_refs(
    db: &Db,
    repository_id: uuid::Uuid,
    digest: &str,
    scope: &str,
    role: Option<&str>,
) -> Result<(), DataError> {
    sqlx::query(
        "UPDATE registry_assets SET deleted_at = now(), updated_at = now() \
         WHERE repository_id = $1 AND digest = $2 AND scope = $3 AND deleted_at IS NULL \
         AND ($4::text IS NULL OR role = $4)",
    )
    .bind(repository_id)
    .bind(digest)
    .bind(scope)
    .bind(role)
    .execute(db.pool())
    .await
    .map_err(|e| internal("asset ref delete", e))?;
    Ok(())
}

// ---- REGISTRY_CONTENT_V1 ----------------------------------------------------

fn manifest_record_from_row(r: db::ContentManifestRow) -> ManifestRecord {
    ManifestRecord {
        id: r.id.to_string(),
        repository_id: r.repository_id.to_string(),
        digest: r.digest,
        media_type: r.media_type,
        artifact_type: r.artifact_type,
        subject_digest: r.subject_digest,
        raw: Bytes::from(r.raw.into_bytes()),
        size: r.size_bytes,
        config_digest: r.config_digest,
    }
}

#[async_trait::async_trait]
impl registry::OciContentStore for DataService {
    async fn commit_manifest(
        &self,
        input: registry::CommitManifestInput,
    ) -> Result<ManifestHandle, DataError> {
        let (pid, _, _) = handle_ids(&input.package)?;
        self.pkg_row(&input.package)?;
        let manifest = manifests::UpsertContentManifestInput {
            digest: input.manifest.digest.clone(),
            media_type: input.manifest.media_type.clone(),
            artifact_type: input.manifest.artifact_type.clone(),
            subject_digest: input.manifest.subject_digest.clone(),
            // EXACT bytes stored as text (single-decode convention).
            raw: String::from_utf8_lossy(&input.manifest.raw).into_owned(),
            size_bytes: input.manifest.size,
            config_digest: input.manifest.config_digest.clone(),
        };
        let blob_digests = input
            .blob_digests
            .as_ref()
            .map(|scoped| (scoped.scope.as_str(), scoped.digests.as_slice()));
        let (id, repository_id, digest) = manifests::commit_content_manifest(
            &self.db,
            self.repo_id,
            pid,
            manifest,
            &input.tags,
            blob_digests,
        )
        .await?;
        Ok(ManifestHandle { id: id.to_string(), repository_id: repository_id.to_string(), digest })
    }

    async fn resolve_manifest(
        &self,
        package: &PackageHandle,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, DataError> {
        let pid = self.pkg_row(package)?;
        manifests::resolve_content_manifest(&self.db, self.repo_id, pid, reference)
            .await
            .map(|o| o.map(manifest_record_from_row))
    }

    async fn list_content_tags(
        &self,
        package: &PackageHandle,
        opts: registry::ContentTagListOptions,
    ) -> Result<registry::ContentTagPage, DataError> {
        let pid = self.pkg_row(package)?;
        let (tags, truncated) =
            manifests::list_content_tags(&self.db, pid, opts.last.as_deref(), opts.page_size)
                .await?;
        Ok(registry::ContentTagPage { tags, truncated })
    }

    async fn list_subject_manifests(
        &self,
        subject_digest: &str,
    ) -> Result<Vec<ManifestRecord>, DataError> {
        manifests::list_content_subject_manifests(&self.db, self.repo_id, subject_digest)
            .await
            .map(|rows| rows.into_iter().map(manifest_record_from_row).collect())
    }

    async fn list_existing_manifest_digests(
        &self,
        package: &PackageHandle,
        digests: &[String],
    ) -> Result<Vec<String>, DataError> {
        let pid = self.pkg_row(package)?;
        manifests::list_existing_content_manifest_digests(&self.db, self.repo_id, pid, digests)
            .await
    }

    async fn list_existing_blob_ref_digests(
        &self,
        scope: &str,
        digests: &[String],
    ) -> Result<Vec<String>, DataError> {
        manifests::list_existing_content_blob_ref_digests(&self.db, self.repo_id, scope, digests)
            .await
    }

    async fn list_manifest_digests_referencing_blob(
        &self,
        package: &PackageHandle,
        digest: &str,
    ) -> Result<Vec<String>, DataError> {
        let pid = self.pkg_row(package)?;
        manifests::list_content_manifest_digests_referencing_blob(
            &self.db,
            self.repo_id,
            pid,
            digest,
        )
        .await
    }

    async fn delete_tags_for_manifest(
        &self,
        package: &PackageHandle,
        manifest: &ManifestHandle,
    ) -> Result<(), DataError> {
        self.pkg_row(package)?;
        manifests::delete_content_tags_for_manifest(
            &self.db,
            uuid_or(&package.id)?,
            uuid_or(&manifest.id)?,
        )
        .await
    }

    async fn delete_manifest_if_unassociated(
        &self,
        manifest: &ManifestHandle,
        digest: &str,
    ) -> Result<bool, DataError> {
        manifests::delete_content_manifest_if_unassociated(
            &self.db,
            self.repo_id,
            uuid_or(&manifest.id)?,
            digest,
        )
        .await
    }

    async fn list_live_manifests_for_package(
        &self,
        package: &PackageHandle,
    ) -> Result<Vec<ManifestRawRecord>, DataError> {
        let pid = self.pkg_row(package)?;
        manifests::list_live_content_manifests_for_package(&self.db, self.repo_id, pid).await.map(
            |rows| {
                rows.into_iter()
                    .map(|(digest, raw)| ManifestRawRecord {
                        digest,
                        raw: Bytes::from(raw.into_bytes()),
                    })
                    .collect()
            },
        )
    }

    async fn list_mount_sources(
        &self,
        digest: &str,
    ) -> Result<Vec<registry::MountSource>, DataError> {
        sessions::list_mount_sources(&self.db, digest).await.map(|rows| {
            rows.into_iter()
                .map(|(org_id, id, mount_path, scope, visibility)| registry::MountSource {
                    org_id: org_id.to_string(),
                    id: id.to_string(),
                    mount_path,
                    visibility: match visibility {
                        db::Visibility::Private => types::Visibility::Private,
                        db::Visibility::Public => types::Visibility::Public,
                    },
                    scope,
                })
                .collect()
        })
    }

    async fn delete_tag(&self, package: &PackageHandle, tag: &str) -> Result<bool, DataError> {
        let pid = self.pkg_row(package)?;
        manifests::delete_content_tag(&self.db, pid, tag).await
    }

    async fn replace_manifest_blob_refs(
        &self,
        package: &PackageHandle,
        manifest: &ManifestHandle,
        digests: &[String],
    ) -> Result<(), DataError> {
        let pid = self.pkg_row(package)?;
        manifests::replace_content_manifest_blob_refs(
            &self.db,
            self.repo_id,
            pid,
            uuid_or(&manifest.id)?,
            digests,
        )
        .await
    }
}
