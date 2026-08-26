//! Package identity lookups — port of
//! `packages/registry-platform/src/repositories/packages.ts`.

use db::{Db, PackageRow, PackageVersionRow};
use hooti_core::Errors;

use crate::content::blobs::{DataResult, internal};

/// Idempotently get-or-create a package within a repo (`findOrCreatePackage`).
pub async fn find_or_create_package(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    name: &str,
    namespace: Option<&str>,
) -> DataResult<PackageRow> {
    sqlx::query_as::<_, PackageRow>(
        "INSERT INTO packages (org_id, repository_id, name, namespace) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (repository_id, name) DO UPDATE SET updated_at = now() \
         RETURNING *",
    )
    .bind(org_id)
    .bind(repository_id)
    .bind(name)
    .bind(namespace)
    .fetch_one(db.pool())
    .await
    .map_err(|e| internal("package upsert", e))
}

/// Find a package by exact name within a repository — no normalization;
/// soft-delete is not modeled on packages so every row is live
/// (`findPackageByName`, widened with explicit ids per REGISTRY_DATA_V1).
pub async fn find_package_by_name(
    db: &Db,
    repository_id: uuid::Uuid,
    name: &str,
) -> DataResult<Option<PackageRow>> {
    sqlx::query_as::<_, PackageRow>(
        "SELECT * FROM packages WHERE repository_id = $1 AND name = $2 LIMIT 1",
    )
    .bind(repository_id)
    .bind(name)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("package lookup", e))
}

/// Find a version regardless of `deleted_at` (`findVersion`).
pub async fn find_version(
    db: &Db,
    package_id: uuid::Uuid,
    version: &str,
) -> DataResult<Option<PackageVersionRow>> {
    sqlx::query_as::<_, PackageVersionRow>(
        "SELECT * FROM package_versions WHERE package_id = $1 AND version = $2 LIMIT 1",
    )
    .bind(package_id)
    .bind(version)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("version lookup", e))
}

/// Find a single live (not soft-deleted) version (`findLiveVersion`).
pub async fn find_live_version(
    db: &Db,
    package_id: uuid::Uuid,
    version: &str,
) -> DataResult<Option<PackageVersionRow>> {
    sqlx::query_as::<_, PackageVersionRow>(
        "SELECT * FROM package_versions WHERE package_id = $1 AND version = $2 \
         AND deleted_at IS NULL LIMIT 1",
    )
    .bind(package_id)
    .bind(version)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("live version lookup", e))
}

/// Parse a seam string id into a UUID (`parse_uuid` helper shared by the data
/// service); invalid identifiers reject as `NAME_INVALID`.
pub fn uuid_of(s: &str) -> Result<uuid::Uuid, hooti_core::RegistryError> {
    uuid::Uuid::parse_str(s).map_err(|_| Errors::name_invalid(None))
}
