//! Organizations. Port of `packages/auth/src/organizations.ts`.

use std::sync::LazyLock;

use uuid::Uuid;

use db::{Db, OrganizationRow};
use types::PermissionKey;

use crate::error::AuthResult;
use crate::permission_grants::permission_grants_for_user;

/// Org-scoped permissions an organization owner receives: every key except
/// the system-scoped set (`system.admin`, `user.*`, `permission.read`).
pub static ORG_OWNER_PERMISSIONS: LazyLock<Vec<PermissionKey>> = LazyLock::new(|| {
    const SYSTEM_SCOPED_PERMISSIONS: &[PermissionKey] = &[
        PermissionKey::SystemAdmin,
        PermissionKey::UserRead,
        PermissionKey::UserCreate,
        PermissionKey::UserUpdate,
        PermissionKey::UserDeactivate,
        PermissionKey::UserResetPassword,
        PermissionKey::PermissionRead,
    ];
    types::PERMISSION_KEYS
        .iter()
        .filter_map(|key| key.parse::<PermissionKey>().ok())
        .filter(|permission| !SYSTEM_SCOPED_PERMISSIONS.contains(permission))
        .collect()
});

/// An org a user can access with their effective permission keys.
#[derive(Debug, Clone)]
pub struct AccessibleOrg {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub permissions: Vec<PermissionKey>,
}

/// Input for [`create_organization_with_owner`].
#[derive(Debug, Clone)]
pub struct CreateOrganizationInput {
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
    pub owner_user_id: Uuid,
}

fn sorted_unique_permissions(
    permissions: impl IntoIterator<Item = PermissionKey>,
) -> Vec<PermissionKey> {
    let mut unique: Vec<PermissionKey> =
        permissions.into_iter().collect::<std::collections::HashSet<_>>().into_iter().collect();
    unique.sort_by_key(|p| p.to_string());
    unique
}

/// Orgs the user belongs to with their effective permission lists.
pub async fn list_accessible_orgs(db: &Db, user_id: Uuid) -> AuthResult<Vec<AccessibleOrg>> {
    struct OrgBase {
        id: Uuid,
        slug: String,
        display_name: String,
    }
    let rows: Vec<(Uuid, String, String)> =
        sqlx::query_as("SELECT o.id, o.slug, o.display_name FROM memberships m INNER JOIN organizations o ON m.org_id = o.id WHERE m.user_id = $1")
            .bind(user_id)
            .fetch_all(db.pool())
            .await?;
    let bases: Vec<OrgBase> = rows
        .into_iter()
        .map(|(id, slug, display_name)| OrgBase { id, slug, display_name })
        .collect();

    // Sequential per-org grant resolution mirrors Promise.all semantics here.
    let mut orgs = Vec::with_capacity(bases.len());
    for org in bases {
        let grants = permission_grants_for_user(db, user_id, Some(org.id)).await?;
        orgs.push(AccessibleOrg {
            id: org.id,
            slug: org.slug,
            display_name: org.display_name,
            permissions: sorted_unique_permissions(
                grants.iter().filter_map(|g| g.permission.parse().ok()),
            ),
        });
    }
    orgs.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(orgs)
}

/// Fetch one org row by id.
pub async fn get_organization_by_id(db: &Db, org_id: Uuid) -> AuthResult<Option<OrganizationRow>> {
    let org =
        sqlx::query_as::<_, OrganizationRow>("SELECT * FROM organizations WHERE id = $1 LIMIT 1")
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
    Ok(org)
}

/// Create an org plus owner membership and owner grants in one tx.
pub async fn create_organization_with_owner(
    db: &Db,
    input: &CreateOrganizationInput,
) -> AuthResult<OrganizationRow> {
    let mut tx = db.pool().begin().await?;
    let org: OrganizationRow = sqlx::query_as(
        "INSERT INTO organizations (slug, display_name, description) VALUES ($1,$2,$3) RETURNING *",
    )
    .bind(&input.slug)
    .bind(&input.display_name)
    .bind(&input.description)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO memberships (org_id, user_id) VALUES ($1,$2)")
        .bind(org.id)
        .bind(input.owner_user_id)
        .execute(&mut *tx)
        .await?;

    for permission in ORG_OWNER_PERMISSIONS.iter() {
        sqlx::query(
            "INSERT INTO permission_grants (org_id, user_id, permission) VALUES ($1,$2,$3)",
        )
        .bind(org.id)
        .bind(input.owner_user_id)
        .bind(permission.as_str())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(org)
}
