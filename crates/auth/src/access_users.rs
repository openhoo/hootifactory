//! User administration surface. Port of `packages/auth/src/access-users.ts`,
//! including the deactivation snapshot/restore machinery with dangling-FK
//! tolerance.

use uuid::Uuid;

use db::{Db, MembershipRow, UserDeactivationSnapshotRow, UserRow};

use crate::error::AuthResult;
use crate::password::hash_password;
use crate::secret::random_secret;

fn like_pattern(query: &str) -> String {
    format!("%{query}%")
}

/// Users ordered newest first, optionally filtered by an ILIKE search across
/// username/email/display name (`listUsers`).
pub async fn list_users(
    db: &Db,
    query: Option<&str>,
    limit: i64,
    offset: i64,
) -> AuthResult<Vec<UserRow>> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT * FROM users");
    if let Some(query) = query {
        let pattern = like_pattern(query);
        qb.push(" WHERE (username ILIKE ")
            .push_bind(pattern.clone())
            .push(" OR email ILIKE ")
            .push_bind(pattern.clone())
            .push(" OR display_name ILIKE ")
            .push_bind(pattern);
    }
    qb.push(" ORDER BY created_at DESC LIMIT ")
        .push_bind(limit.max(0))
        .push(" OFFSET ")
        .push_bind(offset.max(0));
    Ok(qb.build_query_as::<UserRow>().fetch_all(db.pool()).await?)
}

/// Count users matching the optional search filter (`countUsers`).
pub async fn count_users(db: &Db, query: Option<&str>) -> AuthResult<i64> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT count(*) FROM users");
    if let Some(query) = query {
        let pattern = like_pattern(query);
        qb.push(" WHERE (username ILIKE ")
            .push_bind(pattern.clone())
            .push(" OR email ILIKE ")
            .push_bind(pattern.clone())
            .push(" OR display_name ILIKE ")
            .push_bind(pattern);
    }
    Ok(qb.build_query_scalar().fetch_one(db.pool()).await?)
}

/// Fetch one user by id.
pub async fn get_user_by_id(db: &Db, user_id: Uuid) -> AuthResult<Option<UserRow>> {
    let user = sqlx::query_as::<_, UserRow>("SELECT * FROM users WHERE id = $1 LIMIT 1")
        .bind(user_id)
        .fetch_optional(db.pool())
        .await?;
    Ok(user)
}

/// Password mode for admin-created users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordMode {
    None,
    Temporary,
}

/// Input for [`create_admin_user`].
#[derive(Debug, Clone)]
pub struct CreateAdminUserInput {
    pub username: String,
    pub email: String,
    pub display_name: Option<String>,
    pub password_mode: PasswordMode,
}

/// Result of [`create_admin_user`].
#[derive(Debug, Clone)]
pub struct AdminUserOutcome {
    pub user: UserRow,
    pub temporary_password: Option<String>,
}

/// `hoot_temp_` prefixed temporary passwords are capped at 32 chars
/// (`randomSecret("hoot_temp_").slice(0, 32)` in TS).
fn temporary_password() -> String {
    random_secret("hoot_temp_").chars().take(32).collect()
}

/// Create a user from the admin console; emails are lowercased like the TS.
pub async fn create_admin_user(
    db: &Db,
    input: &CreateAdminUserInput,
) -> AuthResult<AdminUserOutcome> {
    let temporary_password = match input.password_mode {
        PasswordMode::Temporary => Some(temporary_password()),
        PasswordMode::None => None,
    };
    let password_hash = match &temporary_password {
        Some(pw) => Some(hash_password(pw).await?),
        None => None,
    };
    let user: UserRow = sqlx::query_as(
        "INSERT INTO users (username, email, display_name, password_hash) \
         VALUES ($1,$2,$3,$4) RETURNING *",
    )
    .bind(&input.username)
    .bind(input.email.to_lowercase())
    .bind(input.display_name.clone())
    .bind(password_hash)
    .fetch_one(db.pool())
    .await?;
    Ok(AdminUserOutcome { user, temporary_password })
}

/// Update username/display name; returns the updated row or `None`. A
/// `Some(_)` inner value overwrites `display_name`, an outer `None` leaves it
/// untouched (parity with the TS spread of optional fields).
#[allow(clippy::type_complexity)]
pub async fn update_user_profile(
    db: &Db,
    user_id: Uuid,
    username: Option<&str>,
    display_name: Option<Option<&str>>,
) -> AuthResult<Option<UserRow>> {
    let user: Option<UserRow> = sqlx::query_as(
        "UPDATE users SET \
         username = COALESCE($2, username), \
         display_name = CASE WHEN $3::boolean THEN $4 ELSE display_name END, \
         updated_at = now() \
         WHERE id = $1 RETURNING *",
    )
    .bind(user_id)
    .bind(username)
    .bind(display_name.is_some())
    .bind(display_name.flatten())
    .fetch_optional(db.pool())
    .await?;
    Ok(user)
}

/// Set a fresh temporary password and return it once.
pub async fn set_temporary_password(db: &Db, user_id: Uuid) -> AuthResult<Option<String>> {
    let temporary_password = temporary_password();
    let hash = hash_password(&temporary_password).await?;
    let updated: Option<(Uuid,)> = sqlx::query_as(
        "UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1 RETURNING id",
    )
    .bind(user_id)
    .bind(hash)
    .fetch_optional(db.pool())
    .await?;
    Ok(updated.map(|_| temporary_password))
}

fn unique_ids(ids: impl IntoIterator<Item = Option<Uuid>>) -> Vec<Uuid> {
    let set: std::collections::HashSet<Uuid> = ids.into_iter().flatten().collect();
    set.into_iter().collect()
}

/// Capture the access a deactivation is about to delete so reactivation can
/// restore it. Insert-only on purpose: deactivating an already-deactivated
/// user keeps the original snapshot instead of overwriting it.
async fn snapshot_access_for_deactivation(
    tx: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> AuthResult<()> {
    let group_rows =
        sqlx::query_as::<_, (Uuid, Uuid, String, Option<String>, Option<String>)>(
            "SELECT org_id, group_id, source, provider, external_key FROM group_memberships WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
    let membership_rows: Vec<(Uuid,)> =
        sqlx::query_as("SELECT org_id FROM memberships WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
    let grant_rows = sqlx::query_as::<_, db::PermissionGrantRow>(
        "SELECT * FROM permission_grants WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;

    let memberships_json = serde_json::to_value(
        membership_rows
            .iter()
            .map(|(org_id,)| db::DeactivatedMembershipSnapshot { org_id: *org_id })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_default();
    let group_memberships_json = serde_json::to_value(
        group_rows
            .iter()
            .map(|(org_id, group_id, source, provider, external_key)| {
                db::DeactivatedGroupMembershipSnapshot {
                    org_id: *org_id,
                    group_id: *group_id,
                    source: source.clone(),
                    provider: provider.clone(),
                    external_key: external_key.clone(),
                }
            })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_default();
    let permission_grants_json = serde_json::to_value(
        grant_rows
            .iter()
            .map(|row| db::DeactivatedPermissionGrantSnapshot {
                org_id: row.org_id,
                permission: row.permission.clone(),
                repository_id: row.repository_id,
                repository_pattern: row.repository_pattern.clone(),
                package_pattern: row.package_pattern.clone(),
                artifact_pattern: row.artifact_pattern.clone(),
                policy: row.policy.clone(),
                token_target: row.token_target.clone(),
                target_token_id: row.target_token_id,
                granted_by_user_id: row.granted_by_user_id,
                source: row.source.clone(),
            })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_default();

    sqlx::query(
        "INSERT INTO user_deactivation_snapshots \
         (user_id, memberships, group_memberships, permission_grants, deactivated_at) \
         VALUES ($1,$2,$3,$4,now()) ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(memberships_json)
    .bind(group_memberships_json)
    .bind(permission_grants_json)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Restore the memberships/grants captured by the deactivation snapshot, then
/// consume it. Referenced rows deleted while inactive are skipped rather than
/// failing reactivation; duplicates are ignored via ON CONFLICT; granters
/// deleted while inactive become NULL (ON DELETE SET NULL FK parity).
async fn restore_access_from_snapshot(
    tx: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> AuthResult<()> {
    let snapshot: Option<UserDeactivationSnapshotRow> =
        sqlx::query_as("DELETE FROM user_deactivation_snapshots WHERE user_id = $1 RETURNING *")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(snapshot) = snapshot else { return Ok(()) };

    // ---- orgs ---------------------------------------------------------
    let org_ids = unique_ids(
        snapshot
            .memberships
            .iter()
            .map(|m| Some(m.org_id))
            .chain(snapshot.permission_grants.iter().map(|g| g.org_id)),
    );
    let mut existing_orgs: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    if !org_ids.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM organizations WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in &org_ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let rows: Vec<(Uuid,)> = qb.build_query_as().fetch_all(&mut *tx).await?;
        existing_orgs.extend(rows.into_iter().map(|(id,)| id));
    }

    let membership_values: Vec<Uuid> = snapshot
        .memberships
        .iter()
        .filter(|m| existing_orgs.contains(&m.org_id))
        .map(|m| m.org_id)
        .collect();
    if !membership_values.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("INSERT INTO memberships (org_id, user_id) ");
        qb.push_values(membership_values.iter(), |mut b, org_id| {
            b.push_bind(*org_id).push_bind(user_id);
        });
        qb.push(" ON CONFLICT DO NOTHING");
        qb.build().execute(&mut *tx).await?;
    }

    // ---- groups -------------------------------------------------------
    let group_ids = unique_ids(snapshot.group_memberships.iter().map(|g| Some(g.group_id)));
    let mut existing_groups: std::collections::HashSet<(Uuid, Uuid)> =
        std::collections::HashSet::new();
    if !group_ids.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "SELECT id, org_id FROM groups WHERE id IN (",
        );
        let mut sep = qb.separated(", ");
        for id in &group_ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let rows: Vec<(Uuid, Uuid)> = qb.build_query_as().fetch_all(&mut *tx).await?;
        existing_groups.extend(rows);
    }
    let group_values: Vec<&db::DeactivatedGroupMembershipSnapshot> = snapshot
        .group_memberships
        .iter()
        .filter(|g| existing_groups.contains(&(g.org_id, g.group_id)))
        .collect();
    if !group_values.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO group_memberships (org_id, group_id, user_id, source, provider, external_key) ",
        );
        qb.push_values(group_values.iter(), |mut b, g| {
            b.push_bind(g.org_id)
                .push_bind(g.group_id)
                .push_bind(user_id)
                .push_bind(&g.source)
                .push_bind(&g.provider)
                .push_bind(&g.external_key);
        });
        qb.push(" ON CONFLICT DO NOTHING");
        qb.build().execute(&mut *tx).await?;
    }

    // ---- repositories / target tokens / granters ----------------------
    let repository_ids = unique_ids(snapshot.permission_grants.iter().map(|g| g.repository_id));
    let mut existing_repositories: std::collections::HashSet<Uuid> =
        std::collections::HashSet::new();
    if !repository_ids.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM repositories WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in &repository_ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let rows: Vec<(Uuid,)> = qb.build_query_as().fetch_all(&mut *tx).await?;
        existing_repositories.extend(rows.into_iter().map(|(id,)| id));
    }
    let target_token_ids = unique_ids(snapshot.permission_grants.iter().map(|g| g.target_token_id));
    let mut existing_target_tokens: std::collections::HashSet<Uuid> =
        std::collections::HashSet::new();
    if !target_token_ids.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM api_tokens WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in &target_token_ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let rows: Vec<(Uuid,)> = qb.build_query_as().fetch_all(&mut *tx).await?;
        existing_target_tokens.extend(rows.into_iter().map(|(id,)| id));
    }
    let granter_ids = unique_ids(snapshot.permission_grants.iter().map(|g| g.granted_by_user_id));
    let mut existing_granters: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    if !granter_ids.is_empty() {
        let mut qb =
            sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT id FROM users WHERE id IN (");
        let mut sep = qb.separated(", ");
        for id in &granter_ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let rows: Vec<(Uuid,)> = qb.build_query_as().fetch_all(&mut *tx).await?;
        existing_granters.extend(rows.into_iter().map(|(id,)| id));
    }

    let grant_values: Vec<&db::DeactivatedPermissionGrantSnapshot> = snapshot
        .permission_grants
        .iter()
        .filter(|g| {
            (g.org_id.is_none() || g.org_id.is_some_and(|o| existing_orgs.contains(&o)))
                && (g.repository_id.is_none()
                    || g.repository_id.is_some_and(|r| existing_repositories.contains(&r)))
                && (g.target_token_id.is_none()
                    || g.target_token_id.is_some_and(|t| existing_target_tokens.contains(&t)))
        })
        .collect();
    if !grant_values.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO permission_grants (user_id, org_id, permission, repository_id, \
             repository_pattern, package_pattern, artifact_pattern, policy, token_target, \
             target_token_id, granted_by_user_id, source) ",
        );
        qb.push_values(grant_values.iter(), |mut b, g| {
            b.push_bind(user_id)
                .push_bind(g.org_id)
                .push_bind(&g.permission)
                .push_bind(g.repository_id)
                .push_bind(&g.repository_pattern)
                .push_bind(&g.package_pattern)
                .push_bind(&g.artifact_pattern)
                .push_bind(&g.policy)
                .push_bind(&g.token_target)
                .push_bind(g.target_token_id)
                .push_bind(g.granted_by_user_id.filter(|id| existing_granters.contains(id)))
                .push_bind(&g.source);
        });
        qb.push(" ON CONFLICT DO NOTHING");
        qb.build().execute(&mut *tx).await?;
    }
    Ok(())
}

/// Members of an org joined with their user rows (`listOrgMembers`).
pub async fn list_org_members(db: &Db, org_id: Uuid) -> AuthResult<Vec<(MembershipRow, UserRow)>> {
    let memberships: Vec<MembershipRow> =
        sqlx::query_as("SELECT * FROM memberships WHERE org_id = $1 ORDER BY created_at DESC")
            .bind(org_id)
            .fetch_all(db.pool())
            .await?;
    let user_ids: Vec<Uuid> = memberships.iter().map(|m| m.user_id).collect();
    let users = fetch_users_by_ids(db, &user_ids).await?;
    Ok(memberships
        .into_iter()
        .filter_map(|membership| {
            let user = users.get(&membership.user_id).cloned()?;
            Some((membership, user))
        })
        .collect())
}

/// Batch-fetch users by id into a lookup map.
pub(crate) async fn fetch_users_by_ids(
    db: &Db,
    ids: &[Uuid],
) -> AuthResult<std::collections::HashMap<Uuid, UserRow>> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new("SELECT * FROM users WHERE id IN (");
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(*id);
    }
    qb.push(")");
    let rows: Vec<UserRow> = qb.build_query_as().fetch_all(db.pool()).await?;
    Ok(rows.into_iter().map(|user| (user.id, user)).collect())
}
/// Deactivate/reactivate a user with snapshot-based access restore
/// (`setUserActive`). Returns the updated row or `None` when unknown.
pub async fn set_user_active(
    db: &Db,
    user_id: Uuid,
    is_active: bool,
) -> AuthResult<Option<UserRow>> {
    let mut tx = db.pool().begin().await?;
    let user: Option<UserRow> = sqlx::query_as(
        "UPDATE users SET is_active = $2, updated_at = now() WHERE id = $1 RETURNING *",
    )
    .bind(user_id)
    .bind(is_active)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = user else { return Ok(None) };

    if !is_active {
        sqlx::query(
            "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE api_tokens SET revoked_at = now(), revoked_by_user_id = $1, \
             revocation_reason = 'owner deactivated', updated_at = now() WHERE owner_user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        snapshot_access_for_deactivation(&mut tx, user_id).await?;
        sqlx::query("DELETE FROM group_memberships WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM memberships WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM permission_grants WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    } else {
        restore_access_from_snapshot(&mut tx, user_id).await?;
    }
    tx.commit().await?;
    Ok(Some(user))
}

/// Add an org member, ignoring duplicates (`addOrgMember`).
pub async fn add_org_member(db: &Db, org_id: Uuid, user_id: Uuid) -> AuthResult<()> {
    sqlx::query("INSERT INTO memberships (org_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
        .bind(org_id)
        .bind(user_id)
        .execute(db.pool())
        .await?;
    Ok(())
}

/// Remove an org member plus their groups and grants in that org
/// (`removeOrgMember`) — all three deletes inside one tx.
pub async fn remove_org_member(db: &Db, org_id: Uuid, user_id: Uuid) -> AuthResult<()> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("DELETE FROM group_memberships WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM permission_grants WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
