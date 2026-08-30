//! DB-backed query helpers the v1 routes need that the `registry-platform`
//! crate does not export yet. Ported 1:1 from
//! `packages/registry-platform/src/{repositories/repositories.ts,
//! repositories/repository-create.ts, repositories/upstreams.ts,
//! repositories/virtual.ts, inventory/inventory.ts, assets/assets.ts,
//! governance/governance.ts}` — same tables, ordering, and pagination
//! semantics; documented deviation: these live in the api crate until the
//! platform crate grows the matching surface.

use axum::http::StatusCode;
use db::{Db, RepositoryRow};
use types::RepoKind;

/// db row enum → wire enum (`RepoKind`): identical vocabularies, distinct types.
#[must_use]
pub fn wire_kind(kind: db::RepoKind) -> types::RepoKind {
    match kind {
        db::RepoKind::Hosted => types::RepoKind::Hosted,
        db::RepoKind::Proxy => types::RepoKind::Proxy,
        db::RepoKind::Virtual => types::RepoKind::Virtual,
    }
}

/// db row enum → wire enum (`Visibility`): identical vocabularies, distinct types.
#[must_use]
pub fn wire_visibility(visibility: db::Visibility) -> types::Visibility {
    match visibility {
        db::Visibility::Private => types::Visibility::Private,
        db::Visibility::Public => types::Visibility::Public,
    }
}
// ---- repositories CRUD (repositories.ts) -----------------------------------

pub async fn get_repository_by_id(
    db: &Db,
    id: uuid::Uuid,
) -> Result<Option<RepositoryRow>, sqlx::Error> {
    sqlx::query_as::<_, RepositoryRow>("SELECT * FROM repositories WHERE id = $1 LIMIT 1")
        .bind(id)
        .fetch_optional(db.pool())
        .await
}

pub async fn count_repositories_for_org(db: &Db, org_id: uuid::Uuid) -> Result<i64, sqlx::Error> {
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM repositories WHERE org_id = $1")
        .bind(org_id)
        .fetch_one(db.pool())
        .await?;
    Ok(count)
}

pub async fn list_repositories_for_org(
    db: &Db,
    org_id: uuid::Uuid,
    page: Option<(i64, i64)>,
) -> Result<Vec<RepositoryRow>, sqlx::Error> {
    // ORDER BY name parity with TS `orderBy(repositories.name)`.
    match page {
        Some((limit, offset)) => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 \
                 ORDER BY name LIMIT $2 OFFSET $3",
            )
            .bind(org_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(db.pool())
            .await
        }
        None => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 ORDER BY name",
            )
            .bind(org_id)
            .fetch_all(db.pool())
            .await
        }
    }
}

/// `computeMountPath` + `createRepository` (`{mountSegment}/{orgSlug}/{name}`,
/// storagePrefix = `{orgId}/{name}`).
#[allow(clippy::too_many_arguments)]
pub async fn create_repository(
    db: &Db,
    org_id: uuid::Uuid,
    org_slug: &str,
    name: &str,
    module_id: &str,
    mount_segment: &str,
    kind: RepoKind,
    visibility: types::Visibility,
    description: Option<&str>,
) -> Result<RepositoryRow, sqlx::Error> {
    let mount_path = format!("{mount_segment}/{org_slug}/{name}");
    sqlx::query_as::<_, RepositoryRow>(
        "INSERT INTO repositories \
         (org_id, name, module_id, kind, visibility, mount_path, storage_prefix, description, config) \
         VALUES ($1,$2,$3,$4::repo_kind,$5::visibility,$6,$7,$8,'{}'::jsonb) RETURNING *",
    )
    .bind(org_id)
    .bind(name)
    .bind(module_id)
    .bind(kind.as_str())
    .bind(visibility.as_str())
    .bind(&mount_path)
    .bind(format!("{org_id}/{name}"))
    .bind(description)
    .fetch_one(db.pool())
    .await
}

/// Outcome of [`create_repository_for_principal`] (`CreateRepositoryUseCaseResult`).
#[derive(Debug)]
pub struct PackageWithRepositoryRow {
    pub pkg_id: uuid::Uuid,
    pub pkg_name: String,
    pub repo: RepositoryRow,
}

#[derive(Debug)]
pub enum CreateRepoOutcome {
    Created(Box<RepositoryRow>),
    Rejected { status: StatusCode, code: &'static str, error: String },
}

fn create_repo_rejection(
    status: StatusCode,
    code: &'static str,
    error: impl Into<String>,
) -> CreateRepoOutcome {
    CreateRepoOutcome::Rejected { status, code, error: error.into() }
}

async fn authorize_repository_create(
    state: &crate::state::AppState,
    principal: &types::Principal,
    org_id: uuid::Uuid,
) -> Result<(), CreateRepoOutcome> {
    let decision = auth::authorize_permission(
        &state.db,
        principal,
        types::PermissionKey::RepositoryCreate,
        &types::ResourceRef {
            r#type: types::ResourceType::Org,
            org_id: Some(org_id.to_string()),
            ..types::ResourceRef::system()
        },
    )
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "repository.create authorization failed");
        create_repo_rejection(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "internal server error",
        )
    })?;
    if decision.allowed {
        return Ok(());
    }
    let status = StatusCode::from_u16(auth::http_status_for_denial(&decision))
        .unwrap_or(StatusCode::FORBIDDEN);
    let code = if status == StatusCode::UNAUTHORIZED { "UNAUTHENTICATED" } else { "FORBIDDEN" };
    let default_error = if status == StatusCode::UNAUTHORIZED {
        "authentication required"
    } else {
        "access denied"
    };
    Err(create_repo_rejection(
        status,
        code,
        decision.reason.unwrap_or_else(|| default_error.to_owned()),
    ))
}

fn repository_mount_segment(
    state: &crate::state::AppState,
    request: &contracts::V1CreateRepositoryRequest,
) -> Result<String, CreateRepoOutcome> {
    let module_id = request.module_id.as_str();
    let Some(adapter) = state.plugins.lookup(module_id) else {
        return Err(create_repo_rejection(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            format!("unsupported registry module '{module_id}'"),
        ));
    };
    if !is_valid_repository_name(request.name.as_str()) {
        return Err(create_repo_rejection(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "repository name must be path-safe: letters, numbers, dots, underscores, or dashes",
        ));
    }
    let descriptor = adapter.descriptor();
    if request.kind == RepoKind::Proxy && !descriptor.capabilities.proxyable {
        return Err(create_repo_rejection(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            format!("proxy repositories are not supported for registry module '{module_id}'"),
        ));
    }
    if request.kind == RepoKind::Virtual && !descriptor.capabilities.virtualizable {
        return Err(create_repo_rejection(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            format!("virtual repositories are not supported for registry module '{module_id}'"),
        ));
    }
    Ok(descriptor.mount_segment.to_owned())
}

async fn organization_slug(
    state: &crate::state::AppState,
    org_id: uuid::Uuid,
) -> Result<String, CreateRepoOutcome> {
    match auth::get_organization_by_id(&state.db, org_id).await {
        Ok(Some(org)) => Ok(org.slug),
        Ok(None) => {
            Err(create_repo_rejection(StatusCode::NOT_FOUND, "NOT_FOUND", "organization not found"))
        }
        Err(err) => {
            tracing::error!(error = %err, "org lookup failed");
            Err(create_repo_rejection(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                "internal server error",
            ))
        }
    }
}

/// The create-repository use case (`createRepositoryForPrincipal`):
/// authorize `repository.create` on the org, validate name/module/kind/visibility
/// against plugin capabilities, then insert.
pub async fn create_repository_for_principal(
    state: &crate::state::AppState,
    principal: &types::Principal,
    org_id: uuid::Uuid,
    request: &contracts::V1CreateRepositoryRequest,
) -> CreateRepoOutcome {
    if let Err(rejection) = authorize_repository_create(state, principal, org_id).await {
        return rejection;
    }
    let mount_segment = match repository_mount_segment(state, request) {
        Ok(segment) => segment,
        Err(rejection) => return rejection,
    };
    let org_slug = match organization_slug(state, org_id).await {
        Ok(slug) => slug,
        Err(rejection) => return rejection,
    };
    let module_id = request.module_id.as_str();
    let name = request.name.as_str();
    let description = request.description.as_ref().map(|d| d.as_str());
    match create_repository(
        &state.db,
        org_id,
        &org_slug,
        name,
        module_id,
        &mount_segment,
        request.kind,
        request.visibility,
        description,
    )
    .await
    {
        Ok(repo) => CreateRepoOutcome::Created(Box::new(repo)),
        Err(err)
            if matches!(
                &err,
                sqlx::Error::Database(db_err)
                    if db_err.kind() == sqlx::error::ErrorKind::UniqueViolation
            ) =>
        {
            CreateRepoOutcome::Rejected {
                status: StatusCode::CONFLICT,
                code: "CONFLICT",
                error: format!("repository '{name}' already exists"),
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "repository insert failed");
            CreateRepoOutcome::Rejected {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "INTERNAL",
                error: "internal server error".to_owned(),
            }
        }
    }
}

/// `isValidRepositoryName` from `repositories/paths.ts`.
#[must_use]
pub fn is_valid_repository_name(name: &str) -> bool {
    !(name.is_empty()
        || name.len() > 256
        || name.contains("..")
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
}

// ---- upstreams / virtual members (upstreams.ts / virtual.ts) ----------------

pub async fn add_upstream(
    db: &Db,
    repository_id: uuid::Uuid,
    url: &str,
    priority: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO repository_upstreams (repository_id, url, priority) VALUES ($1,$2,$3)",
    )
    .bind(repository_id)
    .bind(url)
    .bind(priority)
    .execute(db.pool())
    .await?;
    Ok(())
}

pub async fn add_virtual_member(
    db: &Db,
    virtual_repo_id: uuid::Uuid,
    member_repo_id: uuid::Uuid,
    position: i32,
    max_members: u64,
) -> Result<(), VirtualMemberError> {
    let mut tx = db.pool().begin().await.map_err(VirtualMemberError::Db)?;
    let parent: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT org_id FROM repositories WHERE id = $1 FOR UPDATE")
            .bind(virtual_repo_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(VirtualMemberError::Db)?;
    let member: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT org_id FROM repositories WHERE id = $1")
            .bind(member_repo_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(VirtualMemberError::Db)?;
    if matches!((parent, member), (Some((parent_org,)), Some((member_org,))) if parent_org != member_org)
    {
        return Err(VirtualMemberError::OrgMismatch);
    }
    let count_row: (i64,) =
        sqlx::query_as("SELECT count(*) FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(virtual_repo_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(VirtualMemberError::Db)?;
    if count_row.0 >= i64::try_from(max_members).unwrap_or(i64::MAX) {
        return Err(VirtualMemberError::LimitExceeded);
    }
    sqlx::query(
        "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, position) \
         VALUES ($1,$2,$3) ON CONFLICT (virtual_repo_id, member_repo_id) DO NOTHING",
    )
    .bind(virtual_repo_id)
    .bind(member_repo_id)
    .bind(position)
    .execute(&mut *tx)
    .await
    .map_err(VirtualMemberError::Db)?;
    tx.commit().await.map_err(VirtualMemberError::Db)
}

#[derive(Debug)]
pub enum VirtualMemberError {
    LimitExceeded,
    OrgMismatch,
    Db(sqlx::Error),
}

impl std::fmt::Display for VirtualMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LimitExceeded => f.write_str("virtual repository member limit exceeded"),
            Self::OrgMismatch => f.write_str(
                "virtual repository member must belong to the same organization and module",
            ),
            Self::Db(err) => write!(f, "{err}"),
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
pub struct PackageWithRepositoryJoined {
    #[sqlx(rename = "pkg_id")]
    pub pkg_id: uuid::Uuid,
    #[sqlx(rename = "pkg_name")]
    pub pkg_name: String,
    #[sqlx(flatten)]
    pub repo: RepositoryRow,
}

/// TS `getPackageWithRepository`: package row joined to its repository.
pub async fn get_package_with_repository(
    db: &Db,
    package_id: uuid::Uuid,
) -> Result<Option<PackageWithRepositoryRow>, sqlx::Error> {
    let joined: Option<PackageWithRepositoryJoined> =
        sqlx::query_as::<_, PackageWithRepositoryJoined>(
            "SELECT p.id AS pkg_id, p.name AS pkg_name, r.* FROM packages p \
             INNER JOIN repositories r ON p.repository_id = r.id WHERE p.id = $1 LIMIT 1",
        )
        .bind(package_id)
        .fetch_optional(db.pool())
        .await?;
    Ok(joined.map(|j| PackageWithRepositoryRow {
        pkg_id: j.pkg_id,
        pkg_name: j.pkg_name,
        repo: j.repo,
    }))
}

// ---- inventory (inventory.ts) -----------------------------------------------

use chrono::{DateTime, Utc};

/// `PackageListRow`.
#[derive(Debug, sqlx::FromRow)]
pub struct PackageSummaryRow {
    pub id: uuid::Uuid,
    pub name: String,
    pub latest_version: Option<String>,
}

pub async fn count_repository_packages(
    db: &Db,
    repository_id: uuid::Uuid,
) -> Result<i64, sqlx::Error> {
    let (v,): (i64,) = sqlx::query_as("SELECT count(*) FROM packages WHERE repository_id = $1")
        .bind(repository_id)
        .fetch_one(db.pool())
        .await?;
    Ok(v)
}

pub async fn list_repository_package_summaries(
    db: &Db,
    repository_id: uuid::Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<PackageSummaryRow>, sqlx::Error> {
    sqlx::query_as::<_, PackageSummaryRow>(
        "SELECT id, name, latest_version FROM packages WHERE repository_id = $1 \
         ORDER BY name LIMIT $2 OFFSET $3",
    )
    .bind(repository_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.pool())
    .await
}

/// `PackageVersionSummaryRow`.
#[derive(Debug, sqlx::FromRow)]
pub struct VersionSummaryRow {
    pub version: String,
    pub size_bytes: i64,
    pub created_at: DateTime<Utc>,
}

pub async fn count_live_package_versions(
    db: &Db,
    package_id: uuid::Uuid,
) -> Result<i64, sqlx::Error> {
    let (v,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM package_versions WHERE package_id = $1 AND deleted_at IS NULL",
    )
    .bind(package_id)
    .fetch_one(db.pool())
    .await?;
    Ok(v)
}

pub async fn list_live_package_version_summaries(
    db: &Db,
    package_id: uuid::Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<VersionSummaryRow>, sqlx::Error> {
    sqlx::query_as::<_, VersionSummaryRow>(
        "SELECT version, size_bytes, created_at FROM package_versions \
         WHERE package_id = $1 AND deleted_at IS NULL \
         ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(package_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.pool())
    .await
}

/// `ArtifactListRow`.
#[derive(Debug, sqlx::FromRow)]
pub struct ArtifactSummaryRow {
    pub id: uuid::Uuid,
    pub digest: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub state: db::ArtifactState,
    pub policy_decision: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

pub async fn count_repository_artifacts(
    db: &Db,
    repository_id: uuid::Uuid,
) -> Result<i64, sqlx::Error> {
    let (v,): (i64,) = sqlx::query_as("SELECT count(*) FROM artifacts WHERE repository_id = $1")
        .bind(repository_id)
        .fetch_one(db.pool())
        .await?;
    Ok(v)
}

pub async fn list_repository_artifact_summaries(
    db: &Db,
    repository_id: uuid::Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<ArtifactSummaryRow>, sqlx::Error> {
    sqlx::query_as::<_, ArtifactSummaryRow>(
        "SELECT id, digest, name, version, state, policy_decision, created_at FROM artifacts \
         WHERE repository_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(repository_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.pool())
    .await
}

/// `ArtifactWithRepositoryRow`.
#[derive(Debug)]
pub struct ArtifactWithRepositoryRow {
    pub art_id: uuid::Uuid,
    pub art_digest: String,
    pub repo: RepositoryRow,
}

/// TS `getArtifactWithRepository`.
pub async fn get_artifact_with_repository(
    db: &Db,
    artifact_id: uuid::Uuid,
) -> Result<Option<ArtifactWithRepositoryRow>, sqlx::Error> {
    let row: Option<(uuid::Uuid, String, uuid::Uuid)> =
        sqlx::query_as("SELECT id, digest, repository_id FROM artifacts WHERE id = $1 LIMIT 1")
            .bind(artifact_id)
            .fetch_optional(db.pool())
            .await?;
    let Some((art_id, art_digest, repository_id)) = row else { return Ok(None) };
    let repo = get_repository_by_id(db, repository_id).await?;
    Ok(repo.map(|repo| ArtifactWithRepositoryRow { art_id, art_digest, repo }))
}

/// `ArtifactFindingRow`.
#[derive(Debug, sqlx::FromRow)]
pub struct ArtifactFindingRow {
    pub vuln_id: Option<String>,
    pub r#type: db::FindingType,
    pub severity: db::Severity,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub fixed_version: Option<String>,
    pub title: Option<String>,
}

pub async fn count_artifact_findings(
    db: &Db,
    artifact_id: uuid::Uuid,
    severity: Option<&str>,
) -> Result<i64, sqlx::Error> {
    let (v,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM findings WHERE artifact_id = $1 \
         AND ($2::text IS NULL OR severity::text = $2)",
    )
    .bind(artifact_id)
    .bind(severity)
    .fetch_one(db.pool())
    .await?;
    Ok(v)
}

pub async fn list_artifact_findings(
    db: &Db,
    artifact_id: uuid::Uuid,
    severity: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<Vec<ArtifactFindingRow>, sqlx::Error> {
    sqlx::query_as::<_, ArtifactFindingRow>(
        "SELECT vuln_id, type, severity, package_name, package_version, fixed_version, title \
         FROM findings WHERE artifact_id = $1 AND ($2::text IS NULL OR severity::text = $2) \
         ORDER BY created_at DESC, id LIMIT $3 OFFSET $4",
    )
    .bind(artifact_id)
    .bind(severity)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.pool())
    .await
}

// ---- assets (assets.ts) ------------------------------------------------------

pub async fn list_registry_assets_for_repository(
    db: &Db,
    repository_id: uuid::Uuid,
    package_id: Option<uuid::Uuid>,
    digest: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<db::RegistryAssetRow>, i64), sqlx::Error> {
    let assets = sqlx::query_as::<_, db::RegistryAssetRow>(
        "SELECT * FROM registry_assets WHERE repository_id = $1 AND deleted_at IS NULL \
         AND ($2::uuid IS NULL OR package_id = $2) AND ($3::text IS NULL OR digest = $3) \
         ORDER BY created_at DESC, id DESC LIMIT $4 OFFSET $5",
    )
    .bind(repository_id)
    .bind(package_id)
    .bind(digest)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.pool())
    .await?;
    let (total,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM registry_assets WHERE repository_id = $1 AND deleted_at IS NULL \
         AND ($2::uuid IS NULL OR package_id = $2) AND ($3::text IS NULL OR digest = $3)",
    )
    .bind(repository_id)
    .bind(package_id)
    .bind(digest)
    .fetch_one(db.pool())
    .await?;
    Ok((assets, total))
}

// ---- governance (governance.ts) ----------------------------------------------

pub async fn upsert_scan_policy(
    db: &Db,
    org_id: uuid::Uuid,
    repository_pattern: &str,
    mode: db::PolicyMode,
    block_on_severity: Option<db::Severity>,
) -> Result<db::ScanPolicyRow, sqlx::Error> {
    sqlx::query_as::<_, db::ScanPolicyRow>(
        "INSERT INTO scan_policies (org_id, repository_pattern, mode, block_on_severity) \
         VALUES ($1,$2,$3,$4) \
         ON CONFLICT (org_id, repository_pattern) DO UPDATE SET \
         mode = EXCLUDED.mode, block_on_severity = EXCLUDED.block_on_severity, updated_at = now() \
         RETURNING *",
    )
    .bind(org_id)
    .bind(repository_pattern)
    .bind(mode)
    .bind(block_on_severity)
    .fetch_one(db.pool())
    .await
}

pub async fn get_org_quota(
    db: &Db,
    org_id: uuid::Uuid,
) -> Result<contracts::V1OrgQuota, sqlx::Error> {
    let row: Option<db::QuotaRow> =
        sqlx::query_as("SELECT * FROM quotas WHERE org_id = $1 AND repository_id IS NULL LIMIT 1")
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
    Ok(contracts::V1OrgQuota {
        max_storage_bytes: row
            .as_ref()
            .and_then(|q| q.max_storage_bytes)
            .and_then(|v| u64::try_from(v).ok()),
        used_storage_bytes: row
            .as_ref()
            .and_then(|q| u64::try_from(q.used_storage_bytes).ok())
            .unwrap_or(0),
        max_artifacts: row
            .as_ref()
            .and_then(|q| q.max_artifacts)
            .and_then(|v| u64::try_from(v).ok()),
        used_artifacts: row
            .as_ref()
            .and_then(|q| u64::try_from(q.used_artifacts).ok())
            .unwrap_or(0),
    })
}

pub async fn set_org_quota(
    db: &Db,
    org_id: uuid::Uuid,
    max_storage_bytes: Option<i64>,
    max_artifacts: Option<i64>,
) -> Result<(), sqlx::Error> {
    let mut tx = db.pool().begin().await?;
    // Serialize against the locked incremental adjusts (governance.ts setOrgQuota).
    sqlx::query("SELECT * FROM quotas WHERE org_id = $1 AND repository_id IS NULL FOR UPDATE")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    let usage: (i64, i64) = sqlx::query_as(
        "SELECT \
         coalesce((SELECT sum(b.size_bytes) FROM blob_refs br \
           INNER JOIN repositories r ON br.repository_id = r.id \
           INNER JOIN blobs b ON br.digest = b.digest WHERE r.org_id = $1), 0), \
         coalesce((SELECT count(*) FROM package_versions pv \
           WHERE pv.org_id = $1 AND pv.deleted_at IS NULL), 0)",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO quotas (org_id, repository_id, max_storage_bytes, used_storage_bytes, \
         max_artifacts, used_artifacts) VALUES ($1, NULL, $2, $3, $4, $5) \
         ON CONFLICT (org_id) WHERE repository_id IS NULL DO UPDATE SET \
         max_storage_bytes = EXCLUDED.max_storage_bytes, \
         used_storage_bytes = EXCLUDED.used_storage_bytes, \
         max_artifacts = EXCLUDED.max_artifacts, used_artifacts = EXCLUDED.used_artifacts, \
         updated_at = now()",
    )
    .bind(org_id)
    .bind(max_storage_bytes)
    .bind(usage.0)
    .bind(max_artifacts)
    .bind(usage.1)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

// ---- enum mapping (db row enums → scan-core wire enums) ----------------------

#[must_use]
pub fn wire_severity(severity: db::Severity) -> contracts::Severity {
    match severity {
        db::Severity::Critical => contracts::Severity::Critical,
        db::Severity::High => contracts::Severity::High,
        db::Severity::Medium => contracts::Severity::Medium,
        db::Severity::Low => contracts::Severity::Low,
        db::Severity::Negligible => contracts::Severity::Negligible,
        db::Severity::Unknown => contracts::Severity::Unknown,
    }
}

#[must_use]
pub fn wire_finding_type(t: db::FindingType) -> contracts::FindingType {
    match t {
        db::FindingType::Vuln => contracts::FindingType::Vuln,
        db::FindingType::License => contracts::FindingType::License,
        db::FindingType::Secret => contracts::FindingType::Secret,
        db::FindingType::Malware => contracts::FindingType::Malware,
    }
}

#[must_use]
pub fn wire_artifact_state(s: db::ArtifactState) -> contracts::ArtifactState {
    match s {
        db::ArtifactState::Pending => contracts::ArtifactState::Pending,
        db::ArtifactState::Clean => contracts::ArtifactState::Clean,
        db::ArtifactState::Quarantined => contracts::ArtifactState::Quarantined,
        db::ArtifactState::Blocked => contracts::ArtifactState::Blocked,
    }
}

#[must_use]
pub fn wire_policy_mode(m: db::PolicyMode) -> contracts::PolicyMode {
    match m {
        db::PolicyMode::Audit => contracts::PolicyMode::Audit,
        db::PolicyMode::Enforce => contracts::PolicyMode::Enforce,
    }
}

#[must_use]
pub fn db_policy_mode(m: contracts::PolicyMode) -> db::PolicyMode {
    match m {
        contracts::PolicyMode::Audit => db::PolicyMode::Audit,
        contracts::PolicyMode::Enforce => db::PolicyMode::Enforce,
    }
}

#[must_use]
pub fn db_severity(s: contracts::Severity) -> db::Severity {
    match s {
        contracts::Severity::Critical => db::Severity::Critical,
        contracts::Severity::High => db::Severity::High,
        contracts::Severity::Medium => db::Severity::Medium,
        contracts::Severity::Low => db::Severity::Low,
        contracts::Severity::Negligible => db::Severity::Negligible,
        contracts::Severity::Unknown => db::Severity::Unknown,
    }
}
