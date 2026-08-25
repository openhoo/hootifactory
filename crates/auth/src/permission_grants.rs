//! Permission-grant storage and matching. Port of
//! `packages/auth/src/permission-grants.ts`.

use uuid::Uuid;

pub use db::PermissionGrantRow;
use db::{Db, GroupMembershipRow};
use types::{PermissionKey, ResourceRef};

use crate::error::AuthResult;
use crate::permissions::permission_implies;
use crate::scope::pattern_matches;

/// Input for creating a single permission grant (`CreatePermissionGrantInput`).
#[derive(Debug, Clone)]
pub struct CreatePermissionGrantInput {
    pub org_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub group_id: Option<Uuid>,
    pub token_id: Option<Uuid>,
    pub permission: String,
    pub repository_id: Option<Uuid>,
    pub repository_pattern: Option<String>,
    pub package_pattern: Option<String>,
    pub artifact_pattern: Option<String>,
    pub policy: Option<String>,
    pub token_target: Option<String>,
    pub target_token_id: Option<Uuid>,
    pub granted_by_user_id: Option<Uuid>,
    pub source: Option<String>,
}

/// Insert one grant.
pub async fn create_permission_grant(
    db: &Db,
    input: &CreatePermissionGrantInput,
) -> AuthResult<PermissionGrantRow> {
    let row = sqlx::query_as::<_, PermissionGrantRow>(
        "INSERT INTO permission_grants \
         (org_id, user_id, group_id, token_id, permission, repository_id, repository_pattern, \
          package_pattern, artifact_pattern, policy, token_target, target_token_id, \
          granted_by_user_id, source) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *",
    )
    .bind(input.org_id)
    .bind(input.user_id)
    .bind(input.group_id)
    .bind(input.token_id)
    .bind(&input.permission)
    .bind(input.repository_id)
    .bind(&input.repository_pattern)
    .bind(&input.package_pattern)
    .bind(&input.artifact_pattern)
    .bind(&input.policy)
    .bind(&input.token_target)
    .bind(input.target_token_id)
    .bind(input.granted_by_user_id)
    .bind(&input.source)
    .fetch_one(db.pool())
    .await?;
    Ok(row)
}

/// Subject selector for `replaceSubjectPermissionGrants`.
#[derive(Debug, Clone)]
pub enum GrantSubject {
    User(Uuid),
    Group(Uuid),
    Token(Uuid),
}

impl GrantSubject {
    fn column(&self) -> &'static str {
        match self {
            GrantSubject::User(_) => "user_id",
            GrantSubject::Group(_) => "group_id",
            GrantSubject::Token(_) => "token_id",
        }
    }
}

/// Org filter for `replaceSubjectPermissionGrants` — the TS tri-state:
/// `undefined` keeps every org row, `null` only org-less rows, a value only
/// that org's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgFilter {
    All,
    NullOrg,
    Org(Uuid),
}

/// Replace all grants of one subject within an optional org scope, in a tx.
pub async fn replace_subject_permission_grants(
    db: &Db,
    subject: GrantSubject,
    org_filter: OrgFilter,
    grants: &[CreatePermissionGrantInput],
) -> AuthResult<()> {
    let mut tx = db.pool().begin().await?;
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(format!(
        "DELETE FROM permission_grants WHERE {}",
        subject.column()
    ));
    qb.push(" = ").push_bind(match &subject {
        GrantSubject::User(id) | GrantSubject::Group(id) | GrantSubject::Token(id) => *id,
    });
    match org_filter {
        OrgFilter::All => {}
        OrgFilter::NullOrg => {
            qb.push(" AND org_id IS NULL");
        }
        OrgFilter::Org(_) => {
            qb.push(" AND org_id = ").push_bind(match org_filter {
                OrgFilter::Org(org) => org,
                _ => unreachable!("matched above"),
            });
        }
    }
    qb.build().execute(&mut *tx).await?;

    for grant in grants {
        let _ = create_permission_grant_tx(&mut tx, grant).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Insert one grant inside an existing transaction.
pub async fn create_permission_grant_tx(
    tx: &mut sqlx::PgConnection,
    input: &CreatePermissionGrantInput,
) -> AuthResult<PermissionGrantRow> {
    let row = sqlx::query_as::<_, PermissionGrantRow>(
        "INSERT INTO permission_grants \
         (org_id, user_id, group_id, token_id, permission, repository_id, repository_pattern, \
          package_pattern, artifact_pattern, policy, token_target, target_token_id, \
          granted_by_user_id, source) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *",
    )
    .bind(input.org_id)
    .bind(input.user_id)
    .bind(input.group_id)
    .bind(input.token_id)
    .bind(&input.permission)
    .bind(input.repository_id)
    .bind(&input.repository_pattern)
    .bind(&input.package_pattern)
    .bind(&input.artifact_pattern)
    .bind(&input.policy)
    .bind(&input.token_target)
    .bind(input.target_token_id)
    .bind(input.granted_by_user_id)
    .bind(&input.source)
    .fetch_one(tx)
    .await?;
    Ok(row)
}

/// Direct user-subject grants plus (when scoped to an org) the grants of every
/// group the user belongs to in that org.
pub async fn permission_grants_for_user(
    db: &Db,
    user_id: Uuid,
    org_id: Option<Uuid>,
) -> AuthResult<Vec<PermissionGrantRow>> {
    let direct = if let Some(org_id) = org_id {
        sqlx::query_as::<_, PermissionGrantRow>(
            "SELECT * FROM permission_grants WHERE user_id = $1 \
             AND (org_id = $2 OR org_id IS NULL)",
        )
        .bind(user_id)
        .bind(org_id)
        .fetch_all(db.pool())
        .await?
    } else {
        sqlx::query_as::<_, PermissionGrantRow>(
            "SELECT * FROM permission_grants WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_all(db.pool())
        .await?
    };
    let Some(org_id) = org_id else { return Ok(direct) };

    let memberships: Vec<GroupMembershipRow> =
        sqlx::query_as("SELECT * FROM group_memberships WHERE user_id = $1 AND org_id = $2")
            .bind(user_id)
            .bind(org_id)
            .fetch_all(db.pool())
            .await?;
    let group_ids: Vec<Uuid> = memberships.iter().map(|m| m.group_id).collect();
    if group_ids.is_empty() {
        return Ok(direct);
    }

    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT * FROM permission_grants WHERE group_id IN (",
    );
    let mut sep = qb.separated(", ");
    for id in &group_ids {
        sep.push_bind(*id);
    }
    qb.push(") AND org_id = ").push_bind(org_id);
    let group_grants = qb.build_query_as::<PermissionGrantRow>().fetch_all(db.pool()).await?;

    let mut all = direct;
    all.extend(group_grants);
    Ok(all)
}

/// Token-subject grants.
pub async fn permission_grants_for_token(
    db: &Db,
    token_id: Uuid,
) -> AuthResult<Vec<PermissionGrantRow>> {
    let rows = sqlx::query_as::<_, PermissionGrantRow>(
        "SELECT * FROM permission_grants WHERE token_id = $1",
    )
    .bind(token_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows)
}

/// `scopeMatches(grant, resource)` — including the fully-null-scope rule that
/// makes a bare `system.admin` grant global.
fn scope_matches(grant: &PermissionGrantRow, resource: &ResourceRef) -> bool {
    if grant.permission == "system.admin" {
        return grant.org_id.is_none()
            && grant.repository_id.is_none()
            && grant.repository_pattern.is_none()
            && grant.package_pattern.is_none()
            && grant.artifact_pattern.is_none()
            && grant.policy.is_none()
            && grant.token_target.is_none()
            && grant.target_token_id.is_none();
    }
    let Some(grant_org) = grant.org_id else { return false };
    if Some(grant_org.to_string()) != resource.org_id {
        return false;
    }
    if let Some(repository_id) = grant.repository_id
        && Some(repository_id.to_string()) != resource.repository_id.as_deref().map(str::to_owned)
    {
        return false;
    }
    if let Some(pattern) = &grant.repository_pattern {
        match &resource.repository_name {
            None => return false,
            Some(name) if !pattern_matches(pattern, name) => return false,
            Some(_) => {}
        }
    }
    if let Some(pattern) = &grant.package_pattern {
        match &resource.package_name {
            None => return false,
            Some(name) if !pattern_matches(pattern, name) => return false,
            Some(_) => {}
        }
    }
    if let Some(pattern) = &grant.artifact_pattern {
        match &resource.artifact_ref {
            None => return false,
            Some(reference) if !pattern_matches(pattern, reference) => return false,
            Some(_) => {}
        }
    }
    if let Some(policy) = &grant.policy
        && policy != "*"
        && Some(policy.as_str()) != resource.policy.map(|p| p.as_str())
    {
        return false;
    }
    if let Some(token_target) = &grant.token_target
        && Some(token_target.as_str()) != resource.token_target.map(|t| t.as_str())
    {
        return false;
    }
    if let Some(target_token_id) = grant.target_token_id
        && Some(target_token_id.to_string()) != resource.token_id
    {
        return false;
    }
    true
}

/// Whether one grant satisfies the required permission on the resource.
pub fn permission_grant_allows(
    grant: &PermissionGrantRow,
    required: PermissionKey,
    resource: &ResourceRef,
) -> bool {
    match grant.permission.parse::<PermissionKey>() {
        Ok(granted) => permission_implies(granted, required) && scope_matches(grant, resource),
        Err(_) => false,
    }
}

/// Whether any of the grants satisfies the required permission.
pub fn permission_grants_allow(
    grants: &[PermissionGrantRow],
    required: PermissionKey,
    resource: &ResourceRef,
) -> bool {
    grants.iter().any(|g| permission_grant_allows(g, required, resource))
}
