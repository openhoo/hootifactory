//! DB query helpers for the UI, mirroring `crates/api/src/platform_bridge.rs`
//! (same tables, ordering and pagination semantics). These live in the web
//! crate because the api crate depends on us — the seam cannot be reversed
//! until registry-platform grows this surface.

use db::{Db, RepositoryRow};

// ---- repositories ------------------------------------------------------------

/// `getRepository` — one repo row by id.
pub async fn get_repository_by_id(
    db: &Db,
    id: uuid::Uuid,
) -> Result<Option<RepositoryRow>, sqlx::Error> {
    sqlx::query_as::<_, RepositoryRow>("SELECT * FROM repositories WHERE id = $1 LIMIT 1")
        .bind(id)
        .fetch_optional(db.pool())
        .await
}

/// Count with optional server-side name search.
pub async fn count_repositories_for_org(
    db: &Db,
    org_id: uuid::Uuid,
    q: Option<&str>,
) -> Result<i64, sqlx::Error> {
    let (count,): (i64,) = match q {
        Some(pattern) => {
            sqlx::query_as("SELECT count(*) FROM repositories WHERE org_id = $1 AND name ILIKE $2")
                .bind(org_id)
                .bind(pattern)
                .fetch_one(db.pool())
                .await?
        }
        None => {
            sqlx::query_as("SELECT count(*) FROM repositories WHERE org_id = $1")
                .bind(org_id)
                .fetch_one(db.pool())
                .await?
        }
    };
    Ok(count)
}

/// Org page listing with optional name search (`ORDER BY name` parity).
pub async fn list_repositories_for_org(
    db: &Db,
    org_id: uuid::Uuid,
    q: Option<&str>,
    page: Option<(i64, i64)>,
) -> Result<Vec<RepositoryRow>, sqlx::Error> {
    match (q, page) {
        (Some(pattern), Some((limit, offset))) => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 AND name ILIKE $2 \
                 ORDER BY name LIMIT $3 OFFSET $4",
            )
            .bind(org_id)
            .bind(pattern)
            .bind(limit)
            .bind(offset)
            .fetch_all(db.pool())
            .await
        }
        (Some(pattern), None) => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 AND name ILIKE $2 ORDER BY name",
            )
            .bind(org_id)
            .bind(pattern)
            .fetch_all(db.pool())
            .await
        }
        (None, Some((limit, offset))) => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 ORDER BY name LIMIT $2 OFFSET $3",
            )
            .bind(org_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(db.pool())
            .await
        }
        (None, None) => {
            sqlx::query_as::<_, RepositoryRow>(
                "SELECT * FROM repositories WHERE org_id = $1 ORDER BY name",
            )
            .bind(org_id)
            .fetch_all(db.pool())
            .await
        }
    }
}

/// `computeMountPath` + `createRepository` parity (`{mountSegment}/{orgSlug}/{name}`,
/// storagePrefix `{orgId}/{name}`).
#[allow(clippy::too_many_arguments)]
pub async fn create_repository(
    db: &Db,
    org_id: uuid::Uuid,
    org_slug: &str,
    name: &str,
    module_id: &str,
    mount_segment: &str,
    kind: types::RepoKind,
    visibility: types::Visibility,
    description: Option<&str>,
) -> Result<RepositoryRow, sqlx::Error> {
    let mount_path = format!("{mount_segment}/{org_slug}/{name}");
    sqlx::query_as::<_, RepositoryRow>(
        "INSERT INTO repositories \
         (org_id, name, module_id, kind, visibility, mount_path, storage_prefix, description, \
          config) VALUES ($1,$2,$3,$4::repo_kind,$5::visibility,$6,$7,$8,'{}'::jsonb) RETURNING *",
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

/// Settings update from the detail page; the form always posts all three
/// fields together. Documented deviation: TS shipped no repository-update
/// endpoint; `mount_path`/`storage_prefix` are immutable historical identity
/// and are NOT recomputed on rename.
pub async fn update_repository_settings(
    db: &Db,
    id: uuid::Uuid,
    name: &str,
    description: Option<&str>,
    visibility: types::Visibility,
) -> Result<RepositoryRow, sqlx::Error> {
    sqlx::query_as::<_, RepositoryRow>(
        "UPDATE repositories SET name = $2, description = $3, visibility = $4::visibility, updated_at = now() \
         WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .bind(name)
    .bind(description)
    .bind(visibility.as_str())
    .fetch_one(db.pool())
    .await
}

// ---- upstreams / virtual members ---------------------------------------------

pub async fn list_upstreams(
    db: &Db,
    repository_id: uuid::Uuid,
) -> Result<Vec<db::RepositoryUpstreamRow>, sqlx::Error> {
    sqlx::query_as::<_, db::RepositoryUpstreamRow>(
        "SELECT * FROM repository_upstreams WHERE repository_id = $1 ORDER BY priority, created_at",
    )
    .bind(repository_id)
    .fetch_all(db.pool())
    .await
}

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

pub async fn remove_upstream(
    db: &Db,
    repository_id: uuid::Uuid,
    upstream_id: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    let result =
        sqlx::query("DELETE FROM repository_upstreams WHERE id = $1 AND repository_id = $2")
            .bind(upstream_id)
            .bind(repository_id)
            .execute(db.pool())
            .await?;
    Ok(result.rows_affected() > 0)
}

/// Member joined with its repository row for display (`memberRepo.name`).
#[derive(Debug, sqlx::FromRow)]
pub struct VirtualMemberWithRepo {
    pub member_repo_id: uuid::Uuid,
    pub position: i32,
    pub member_name: String,
    pub member_kind: db::RepoKind,
}

pub async fn list_virtual_members(
    db: &Db,
    virtual_repo_id: uuid::Uuid,
) -> Result<Vec<VirtualMemberWithRepo>, sqlx::Error> {
    sqlx::query_as::<_, VirtualMemberWithRepo>(
        "SELECT m.member_repo_id, m.position, r.name AS member_name, r.kind AS member_kind \
         FROM virtual_repo_members m \
         INNER JOIN repositories r ON r.id = m.member_repo_id \
         WHERE m.virtual_repo_id = $1 ORDER BY m.position, m.created_at",
    )
    .bind(virtual_repo_id)
    .fetch_all(db.pool())
    .await
}

/// Limit check mirrors platform_bridge / TS `VirtualMemberLimitExceededError`.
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

pub async fn remove_virtual_member(
    db: &Db,
    virtual_repo_id: uuid::Uuid,
    member_repo_id: uuid::Uuid,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1 AND member_repo_id = $2",
    )
    .bind(virtual_repo_id)
    .bind(member_repo_id)
    .execute(db.pool())
    .await?;
    Ok(result.rows_affected() > 0)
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
            Self::LimitExceeded => write!(f, "virtual repository member limit exceeded"),
            Self::OrgMismatch => {
                write!(f, "virtual repository member must belong to the same organization")
            }
            Self::Db(err) => write!(f, "{err}"),
        }
    }
}

// ---- inventory ----------------------------------------------------------------

/// `PackageListRow`.
#[derive(Debug, sqlx::FromRow)]
pub struct PackageSummaryRow {
    pub id: uuid::Uuid,
    pub name: String,
    pub latest_version: Option<String>,
}

/// Versions-per-package for the packages table ("versions count" column).
#[derive(Debug, sqlx::FromRow)]
pub struct PackageUiRow {
    pub id: uuid::Uuid,
    pub name: String,
    pub latest_version: Option<String>,
    pub version_count: i64,
    pub size_bytes: i64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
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

/// Packages table rows: live-version count + summed live sizes per package.
pub async fn list_repository_package_ui_rows(
    db: &Db,
    repository_id: uuid::Uuid,
    limit: i64,
    offset: i64,
) -> Result<Vec<PackageUiRow>, sqlx::Error> {
    sqlx::query_as::<_, PackageUiRow>(
        "SELECT p.id, p.name, p.latest_version, \
           coalesce(vc.count, 0) AS version_count, \
           coalesce(sz.total, 0) AS size_bytes, \
           p.updated_at \
         FROM packages p \
         LEFT JOIN (SELECT package_id, count(*) AS count FROM package_versions \
                    WHERE deleted_at IS NULL GROUP BY package_id) vc ON vc.package_id = p.id \
         LEFT JOIN (SELECT pv.package_id, sum(pv.size_bytes) AS total FROM package_versions pv \
                    WHERE pv.deleted_at IS NULL GROUP BY pv.package_id) sz ON sz.package_id = p.id \
         WHERE p.repository_id = $1 \
         ORDER BY p.name LIMIT $2 OFFSET $3",
    )
    .bind(repository_id)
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
    pub created_at: chrono::DateTime<chrono::Utc>,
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

// ---- governance ---------------------------------------------------------------

/// Quota display values (org-level row; absent row reads as unlimited usage 0).
#[derive(Debug, Clone, Default)]
pub struct QuotaDisplay {
    pub max_storage_bytes: Option<u64>,
    pub used_storage_bytes: u64,
    pub max_artifacts: Option<u64>,
    pub used_artifacts: u64,
}

pub async fn get_org_quota(db: &Db, org_id: uuid::Uuid) -> Result<QuotaDisplay, sqlx::Error> {
    let row: Option<db::QuotaRow> =
        sqlx::query_as("SELECT * FROM quotas WHERE org_id = $1 AND repository_id IS NULL LIMIT 1")
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
    Ok(QuotaDisplay {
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

/// Latest retention policy configured directly on a repository.
#[derive(Debug, sqlx::FromRow)]
pub struct RetentionPolicyDisplay {
    pub keep_last_n: Option<i64>,
    pub max_age_days: Option<i64>,
    pub tag_pattern: Option<String>,
}

pub async fn get_repository_retention(
    db: &Db,
    repository_id: uuid::Uuid,
) -> Result<Option<RetentionPolicyDisplay>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct Raw {
        rules: serde_json::Value,
    }
    let raw: Option<Raw> = sqlx::query_as::<_, Raw>(
        "SELECT rules FROM retention_policies WHERE repository_id = $1 \
                                  ORDER BY updated_at DESC LIMIT 1",
    )
    .bind(repository_id)
    .fetch_optional(db.pool())
    .await?;
    Ok(raw.and_then(|raw| {
        serde_json::from_value::<db::RetentionRule>(raw.rules).ok().map(|rules| {
            RetentionPolicyDisplay {
                keep_last_n: rules.keep_last_n,
                max_age_days: rules.max_age_days,
                tag_pattern: rules.tag_pattern,
            }
        })
    }))
}
