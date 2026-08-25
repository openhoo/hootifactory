//! Group administration. Port of `packages/auth/src/access-groups.ts`,
//! including the anti-escalation dominance check on `addGroupMember`.

use uuid::Uuid;

use db::{Db, GroupMembershipRow, GroupRow, PermissionGrantRow};
use types::{Principal, TokenGrant};

use crate::error::AuthResult;
use crate::tokens::permission_grant_to_token_grant;

/// Groups of an org, newest first (`listGroups`).
pub async fn list_groups(db: &Db, org_id: Uuid) -> AuthResult<Vec<GroupRow>> {
    let rows = sqlx::query_as::<_, GroupRow>(
        "SELECT * FROM groups WHERE org_id = $1 ORDER BY created_at DESC",
    )
    .bind(org_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// Fetch a group by id.
pub async fn get_group_by_id(db: &Db, group_id: Uuid) -> AuthResult<Option<GroupRow>> {
    let group = sqlx::query_as::<_, GroupRow>("SELECT * FROM groups WHERE id = $1 LIMIT 1")
        .bind(group_id)
        .fetch_optional(db.pool())
        .await?;
    Ok(group)
}

/// Fetch a group scoped to one org.
pub async fn get_group_in_org(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
) -> AuthResult<Option<GroupRow>> {
    let group =
        sqlx::query_as::<_, GroupRow>("SELECT * FROM groups WHERE id = $1 AND org_id = $2 LIMIT 1")
            .bind(group_id)
            .bind(org_id)
            .fetch_optional(db.pool())
            .await?;
    Ok(group)
}

/// Input for [`create_group`].
#[derive(Debug, Clone)]
pub struct CreateGroupInput {
    pub org_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
}

/// Create a group.
pub async fn create_group(db: &Db, input: &CreateGroupInput) -> AuthResult<GroupRow> {
    let group: GroupRow =
        sqlx::query_as("INSERT INTO groups (org_id, slug, display_name, description) VALUES ($1,$2,$3,$4) RETURNING *")
            .bind(input.org_id)
            .bind(&input.slug)
            .bind(&input.display_name)
            .bind(input.description.clone())
            .fetch_one(db.pool())
            .await?;
    Ok(group)
}

/// Update group fields; `None` fields are left untouched. Returns the updated
/// row or `None` when the group is not in the org.
#[allow(clippy::type_complexity)]
pub async fn update_group(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
    slug: Option<&str>,
    display_name: Option<&str>,
    description: Option<Option<&str>>,
) -> AuthResult<Option<GroupRow>> {
    let group: Option<GroupRow> = sqlx::query_as(
        "UPDATE groups SET \
         slug = COALESCE($3, slug), \
         display_name = COALESCE($4, display_name), \
         description = CASE WHEN $5::boolean THEN $6 ELSE description END, \
         updated_at = now() \
         WHERE id = $2 AND org_id = $1 RETURNING *",
    )
    .bind(org_id)
    .bind(group_id)
    .bind(slug)
    .bind(display_name)
    .bind(description.is_some())
    .bind(description.flatten())
    .fetch_optional(db.pool())
    .await?;
    Ok(group)
}

/// Delete a group; returns whether a row was removed.
pub async fn delete_group(db: &Db, org_id: Uuid, group_id: Uuid) -> AuthResult<bool> {
    let deleted: Option<(Uuid,)> =
        sqlx::query_as("DELETE FROM groups WHERE id = $2 AND org_id = $1 RETURNING id")
            .bind(org_id)
            .bind(group_id)
            .fetch_optional(db.pool())
            .await?;
    Ok(deleted.is_some())
}

/// Group members joined with user rows (`listGroupMembers`). Two queries keep
/// column names unambiguous for the row decoders.
pub async fn list_group_members(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
) -> AuthResult<Vec<(GroupMembershipRow, db::UserRow)>> {
    let memberships: Vec<GroupMembershipRow> = sqlx::query_as(
        "SELECT * FROM group_memberships WHERE org_id = $1 AND group_id = $2 ORDER BY created_at DESC",
    )
    .bind(org_id)
    .bind(group_id)
    .fetch_all(db.pool())
    .await?;
    let user_ids: Vec<Uuid> = memberships.iter().map(|m| m.user_id).collect();
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT * FROM users WHERE id IN (");
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut sep = qb.separated(", ");
    for id in &user_ids {
        sep.push_bind(*id);
    }
    qb.push(")");
    let users: Vec<db::UserRow> = qb.build_query_as().fetch_all(db.pool()).await?;
    let by_id: std::collections::HashMap<Uuid, db::UserRow> =
        users.into_iter().map(|user| (user.id, user)).collect();
    Ok(memberships
        .into_iter()
        .filter_map(|membership| {
            let user = by_id.get(&membership.user_id).cloned()?;
            Some((membership, user))
        })
        .collect())
}

/// Failure modes of [`add_group_member`] (`AddGroupMemberResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddGroupMemberError {
    GroupNotFound,
    UserNotMember,
    GrantEscalation(String),
}

impl std::fmt::Display for AddGroupMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GroupNotFound => write!(f, "group not found"),
            Self::UserNotMember => write!(f, "user is not a member of this organization"),
            Self::GrantEscalation(detail) => write!(
                f,
                "adding a member to this group would grant permissions beyond your own ({detail})"
            ),
        }
    }
}

/// Add a member to a group. Membership conveys every grant the group holds,
/// so the acting principal must dominate the group's current grants using the
/// same machinery as grant assignment — with `allowSystemAdmin`, since we are
/// checking existing grants rather than assigning new ones. Removing a member
/// needs no such check: it only ever reduces access.
pub async fn add_group_member(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
    user_id: Uuid,
    principal: &Principal,
) -> AuthResult<Result<(), AddGroupMemberError>> {
    let Some(_group) = get_group_in_org(db, org_id, group_id).await? else {
        return Ok(Err(AddGroupMemberError::GroupNotFound));
    };

    let group_grants = grants_for_group(db, org_id, group_id).await?;
    if !group_grants.is_empty() {
        let validation = validate_group_dominance(db, principal, org_id, &group_grants).await?;
        if let Err(error) = validation {
            return Ok(Err(AddGroupMemberError::GrantEscalation(error)));
        }
    }

    let mut tx = db.pool().begin().await?;
    let membership: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM memberships WHERE org_id = $1 AND user_id = $2 LIMIT 1")
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if membership.is_none() {
        return Ok(Err(AddGroupMemberError::UserNotMember));
    }

    sqlx::query(
        "INSERT INTO group_memberships (org_id, group_id, user_id) VALUES ($1,$2,$3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(group_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

/// Dominance check over existing group grants (`allowSystemAdmin: true`),
/// delegating to the shared grant-assignment validation machinery.
async fn validate_group_dominance(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
    group_grants: &[PermissionGrantRow],
) -> AuthResult<Result<(), String>> {
    let token_grants: Vec<TokenGrant> =
        group_grants.iter().map(permission_grant_to_token_grant).collect();
    // Reuse the shared grant-assignment machinery with allowSystemAdmin:
    // a group that already holds system.admin may only gain members through
    // an actor who holds system.admin themselves.
    if let Err(error) = crate::token_grants::validate_assignable_permission_grants(
        db,
        principal,
        org_id,
        &token_grants,
        true,
    )
    .await?
    {
        return Ok(Err(error));
    }
    Ok(Ok(()))
}

/// Remove a group member (`removeGroupMember`).
pub async fn remove_group_member(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
    user_id: Uuid,
) -> AuthResult<()> {
    sqlx::query(
        "DELETE FROM group_memberships WHERE org_id = $1 AND group_id = $2 AND user_id = $3",
    )
    .bind(org_id)
    .bind(group_id)
    .bind(user_id)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// All grants held directly by a group in an org (`grantsForGroup`).
pub async fn grants_for_group(
    db: &Db,
    org_id: Uuid,
    group_id: Uuid,
) -> AuthResult<Vec<PermissionGrantRow>> {
    let rows = sqlx::query_as::<_, PermissionGrantRow>(
        "SELECT * FROM permission_grants WHERE org_id = $1 AND group_id = $2",
    )
    .bind(org_id)
    .bind(group_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}
