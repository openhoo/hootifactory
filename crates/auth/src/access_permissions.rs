//! Permission catalog + group-grant replacement + system-admin bootstrap.
//! Port of `packages/auth/src/access-permissions.ts`.

use uuid::Uuid;

use db::{Db, PermissionGrantRow};
use types::{PermissionKey, TokenGrant};

use crate::Principal;
use crate::access_groups::get_group_in_org;
use crate::error::AuthResult;
use crate::permissions::{PERMISSIONS, permission_description};
use crate::token_grants::validate_assignable_permission_grants;
use crate::tokens::sort_token_grants;

/// `source` marker for bootstrap-managed `system.admin` grants
/// (`SYSTEM_ADMIN_BOOTSTRAP_SOURCE`).
pub const SYSTEM_ADMIN_BOOTSTRAP_SOURCE: &str = "bootstrap";

/// One catalog entry (`PermissionCatalogEntry`).
#[derive(Debug, Clone)]
pub struct PermissionCatalogEntry {
    pub key: PermissionKey,
    pub description: &'static str,
}

/// The 38-key catalog with descriptions (`permissionCatalog`).
pub fn permission_catalog() -> Vec<PermissionCatalogEntry> {
    PERMISSIONS
        .iter()
        .map(|key| PermissionCatalogEntry { key: *key, description: permission_description(*key) })
        .collect()
}

/// Convert a wire grant into insertable columns
/// (`tokenGrantToPermissionGrant`).
#[derive(Debug, Clone)]
pub struct TokenGrantValues {
    pub org_id: Uuid,
    pub group_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub token_id: Option<Uuid>,
    pub permission: String,
    pub repository_pattern: Option<String>,
    pub package_pattern: Option<String>,
    pub artifact_pattern: Option<String>,
    pub policy: Option<String>,
    pub token_target: Option<String>,
    pub target_token_id: Option<Uuid>,
    pub granted_by_user_id: Option<Uuid>,
}

pub fn token_grant_values(
    org_id: Uuid,
    group_id: Option<Uuid>,
    user_id: Option<Uuid>,
    token_id: Option<Uuid>,
    grant: &TokenGrant,
    granted_by_user_id: Option<Uuid>,
) -> TokenGrantValues {
    TokenGrantValues {
        org_id,
        group_id,
        user_id,
        token_id,
        permission: grant.permission.as_str().to_owned(),
        repository_pattern: grant.repository.clone(),
        package_pattern: grant.package.clone(),
        artifact_pattern: grant.artifact.clone(),
        policy: grant.policy.map(|p| p.to_string()),
        token_target: grant.token_target.map(|t| t.to_string()),
        target_token_id: grant.token_id.clone().and_then(|s| s.parse().ok()),
        granted_by_user_id,
    }
}

/// Outcome of [`replace_group_grants`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaceGroupGrantsError {
    GroupNotFound,
    InvalidGrant(String),
}

impl std::fmt::Display for ReplaceGroupGrantsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GroupNotFound => write!(f, "group not found"),
            Self::InvalidGrant(error) => write!(f, "{error}"),
        }
    }
}

/// Validate-then-replace all grants of one group in one flow
/// (`replaceGroupGrants`): the dominance validation runs before any delete so
/// a rejected request never mutates existing grants.
pub async fn replace_group_grants(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
    principal: &Principal,
    grants: &[TokenGrant],
    granted_by_user_id: Option<Uuid>,
) -> AuthResult<Result<(), ReplaceGroupGrantsError>> {
    if get_group_in_org(db, org_id, group_id).await?.is_none() {
        return Ok(Err(ReplaceGroupGrantsError::GroupNotFound));
    }
    let validation =
        validate_assignable_permission_grants(db, principal, org_id, grants, false).await?;
    if let Err(error) = validation {
        return Ok(Err(ReplaceGroupGrantsError::InvalidGrant(error)));
    }

    let mut tx = db.pool().begin().await?;
    sqlx::query("DELETE FROM permission_grants WHERE org_id = $1 AND group_id = $2")
        .bind(org_id)
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
    for grant in grants {
        let values =
            token_grant_values(org_id, Some(group_id), None, None, grant, granted_by_user_id);
        sqlx::query(
            "INSERT INTO permission_grants \
             (org_id, group_id, permission, repository_pattern, package_pattern, \
              artifact_pattern, policy, token_target, target_token_id, granted_by_user_id) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(values.org_id)
        .bind(values.group_id)
        .bind(&values.permission)
        .bind(&values.repository_pattern)
        .bind(&values.package_pattern)
        .bind(&values.artifact_pattern)
        .bind(&values.policy)
        .bind(&values.token_target)
        .bind(values.target_token_id)
        .bind(values.granted_by_user_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Ok(()))
}

/// Result of [`bootstrap_system_admins`] (`{ granted, revoked, missing }`).
#[derive(Debug, Clone, Default)]
pub struct BootstrapSystemAdminsResult {
    pub granted: Vec<Uuid>,
    pub revoked: Vec<Uuid>,
    pub missing: Vec<String>,
}

/// Reconcile bootstrap-managed `system.admin` grants against the configured
/// admin list (`bootstrapSystemAdmins`). Managed rows whose users left the
/// desired set are revoked; desired users without any grant receive one
/// (`source='bootstrap'`); ids without an existing user are reported as
/// missing — including unparsable strings, matching the TS deduped input.
pub async fn bootstrap_system_admins(
    db: &Db,
    user_ids: &[String],
) -> AuthResult<BootstrapSystemAdminsResult> {
    // Deduped raw input drives the missing report; parsed ids drive SQL.
    let mut raw_desired: Vec<String> = user_ids.to_vec();
    raw_desired.sort();
    raw_desired.dedup();
    let mut desired: Vec<Uuid> = raw_desired.iter().filter_map(|id| id.parse().ok()).collect();
    desired.sort();
    desired.dedup();

    // Existing users among the desired set.
    let mut existing_users: Vec<Uuid> = Vec::new();
    if !desired.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM users WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in &desired {
            sep.push_bind(*id);
        }
        qb.push(")");
        existing_users = qb
            .build_query_as::<(Uuid,)>()
            .fetch_all(db.pool())
            .await?
            .into_iter()
            .map(|(id,)| id)
            .collect();
    }
    let missing: Vec<String> = raw_desired
        .iter()
        .filter(|id| match id.parse::<Uuid>() {
            Ok(parsed) => !existing_users.contains(&parsed),
            Err(_) => true,
        })
        .cloned()
        .collect();

    let mut tx = db.pool().begin().await?;

    // Desired users that already hold any system.admin grant (any source).
    let mut already_admin: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    if !existing_users.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "SELECT user_id FROM permission_grants WHERE permission = 'system.admin' AND user_id IN (",
        );
        let mut sep = qb.separated(", ");
        for id in &existing_users {
            sep.push_bind(*id);
        }
        qb.push(")");
        for row in qb.build_query_as::<(Option<Uuid>,)>().fetch_all(&mut *tx).await? {
            if let Some(user_id) = row.0 {
                already_admin.insert(user_id);
            }
        }
    }

    // Bootstrap-managed admin rows.
    let managed_rows: Vec<(Option<Uuid>,)> = sqlx::query_as(
        "SELECT user_id FROM permission_grants WHERE permission = 'system.admin' AND source = $1",
    )
    .bind(SYSTEM_ADMIN_BOOTSTRAP_SOURCE)
    .fetch_all(&mut *tx)
    .await?;
    let managed_user_ids: std::collections::HashSet<Uuid> =
        managed_rows.into_iter().filter_map(|(user_id,)| user_id).collect();

    // Revoked: managed rows whose users are no longer desired/existing.
    let revoked: Vec<Uuid> = managed_user_ids
        .iter()
        .filter(|user_id| !existing_users.contains(user_id))
        .copied()
        .collect();
    if !revoked.is_empty() && !existing_users.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "DELETE FROM permission_grants WHERE permission = 'system.admin' AND source = $1 \
             AND user_id NOT IN (",
        );
        let mut sep = qb.separated(", ");
        for id in &existing_users {
            sep.push_bind(*id);
        }
        qb.push(")");
        qb.build().execute(&mut *tx).await?;
    } else if !revoked.is_empty() {
        sqlx::query(
            "DELETE FROM permission_grants WHERE permission = 'system.admin' AND source = $1",
        )
        .bind(SYSTEM_ADMIN_BOOTSTRAP_SOURCE)
        .execute(&mut *tx)
        .await?;
    }

    // Granted: existing users without any system.admin grant yet.
    let granted: Vec<Uuid> = existing_users
        .iter()
        .filter(|user_id| !already_admin.contains(*user_id))
        .copied()
        .collect();
    for user_id in &granted {
        sqlx::query(
            "INSERT INTO permission_grants (user_id, permission, source) VALUES ($1,'system.admin',$2)",
        )
        .bind(user_id)
        .bind(SYSTEM_ADMIN_BOOTSTRAP_SOURCE)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    Ok(BootstrapSystemAdminsResult { granted, revoked, missing })
}

/// Read a group's grants back as canonical-sorted wire grants.
pub async fn group_grants_as_token_grants(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
) -> AuthResult<Vec<TokenGrant>> {
    let rows = crate::access_groups::grants_for_group(db, org_id, group_id).await?;
    Ok(sort_token_grants(rows.iter().map(crate::tokens::permission_grant_to_token_grant).collect()))
}

/// Type kept for callers matching the TS `PermissionGrantRow` export shape.
pub type CatalogRow = PermissionGrantRow;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_38_keys_with_descriptions() {
        let catalog = permission_catalog();
        assert_eq!(catalog.len(), 38);
        assert_eq!(catalog[0].key, PermissionKey::SystemAdmin);
        assert!(catalog.iter().all(|entry| !entry.description.is_empty()));
        assert_eq!(
            catalog.iter().find(|e| e.key == PermissionKey::RepositoryWrite).map(|e| e.description),
            Some("Publish repository content.")
        );
    }
}
