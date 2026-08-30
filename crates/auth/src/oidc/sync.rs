//! OIDC user sync: identity linking, managed-group provisioning, and full
//! replacement of provider-managed memberships. Port of
//! `packages/auth/src/oidc-sync.ts`.

use uuid::Uuid;

use db::{Db, UserExternalIdp, UserRow};
use hooti_core::trim_char;
use types::{Principal, ResourceRef, ResourceType};

use super::types::{
    OIDC_PROVIDER, OidcGroupGrant, OidcProviderConfig, SyncOidcUserInput, SyncOidcUserOptions,
    SyncedOidcUser,
};
use crate::error::{AuthError, AuthResult};

/// Raised when an OIDC identity's email matches an existing local user and
/// the flow requires explicit confirmation before linking
/// (`OidcEmailLinkRequiredError`).
#[derive(Debug, thiserror::Error)]
#[error("oidc: email link confirmation required")]
pub struct OidcEmailLinkRequiredError {
    pub user_id: Uuid,
    pub email: String,
}

impl AuthError {
    /// Build the typed link-required error for `?`-style propagation.
    pub fn email_link_required(user_id: Uuid, email: String) -> AuthError {
        AuthError::Internal(format!("oidc: email link required for {email} (user {user_id})"))
    }
}

fn normalize_username(value: Option<&str>, fallback: &str) -> String {
    let source = value.filter(|v| !v.trim().is_empty()).unwrap_or(fallback);
    let mut collapsed = String::with_capacity(source.len());
    let mut last_was_sep = false;
    for ch in source.to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '.' || ch == '_' || ch == '-' {
            collapsed.push(ch);
            last_was_sep = false;
        } else if !last_was_sep {
            collapsed.push('-');
            last_was_sep = true;
        }
    }
    let base = trim_char(&collapsed, '-');
    let base: String = base.chars().take(96).collect();
    if base.is_empty() {
        format!("oidc-{}", Uuid::new_v4().simple().to_string()[..8].to_owned())
    } else {
        base
    }
}

fn managed_group_external_key(issuer: &str, group: &str) -> String {
    serde_json::to_string(&[issuer, group]).unwrap_or_else(|e| panic!("{e}"))
}

fn no_mapped_access_error(input: &SyncOidcUserInput) -> AuthError {
    if input.grants.is_empty() {
        AuthError::internal("oidc: no mapped groups")
    } else {
        AuthError::internal("oidc: no mapped organizations exist")
    }
}

/// Whether an OIDC identity already belongs to a different user.
pub async fn oidc_identity_belongs_to_another_user(
    db: &Db,
    issuer: &str,
    subject: &str,
    user_id: Uuid,
) -> AuthResult<bool> {
    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT user_id FROM external_identities \
         WHERE provider = $1 AND issuer = $2 AND subject = $3 LIMIT 1",
    )
    .bind(OIDC_PROVIDER)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(db.pool())
    .await?;
    Ok(existing.is_some_and(|(existing_user,)| existing_user != user_id))
}

/// Resolve org ids for the grant slugs and drop unmapped ones.
async fn resolve_valid_grants(
    db: &Db,
    input: &SyncOidcUserInput,
) -> AuthResult<Vec<(OidcGroupGrant, Uuid)>> {
    let mapped_slugs: Vec<String> = {
        let mut slugs: Vec<String> = input.grants.iter().map(|g| g.org.clone()).collect();
        slugs.sort();
        slugs.dedup();
        slugs
    };
    let mut org_by_slug: std::collections::HashMap<String, Uuid> = std::collections::HashMap::new();
    if !mapped_slugs.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "SELECT slug, id FROM organizations WHERE slug IN (",
        );
        let mut sep = qb.separated(", ");
        for slug in &mapped_slugs {
            sep.push_bind(slug.clone());
        }
        qb.push(")");
        let rows: Vec<(String, Uuid)> = qb.build_query_as().fetch_all(db.pool()).await?;
        org_by_slug.extend(rows);
    }
    Ok(input
        .grants
        .iter()
        .filter_map(|grant| {
            let org_id = org_by_slug.get(&grant.org).copied()?;
            Some((grant.clone(), org_id))
        })
        .collect())
}

async fn linked_oidc_user(
    tx: &mut sqlx::PgConnection,
    input: &SyncOidcUserInput,
) -> AuthResult<Option<UserRow>> {
    let linked: Option<UserRow> = sqlx::query_as(
        "SELECT users.* FROM external_identities \
         INNER JOIN users ON external_identities.user_id = users.id \
         WHERE external_identities.provider = $1 AND external_identities.issuer = $2 \
           AND external_identities.subject = $3 LIMIT 1",
    )
    .bind(OIDC_PROVIDER)
    .bind(&input.issuer)
    .bind(&input.subject)
    .fetch_optional(&mut *tx)
    .await?;
    if linked.as_ref().is_some_and(|user| !user.is_active) {
        return Err(AuthError::internal("oidc: linked user is disabled"));
    }
    Ok(linked)
}

async fn email_link_candidate(
    tx: &mut sqlx::PgConnection,
    input: &SyncOidcUserInput,
    options: &SyncOidcUserOptions,
) -> AuthResult<Option<UserRow>> {
    let Some(email) = &input.email else { return Ok(None) };
    let existing: Option<UserRow> = sqlx::query_as("SELECT * FROM users WHERE email = $1 LIMIT 1")
        .bind(email)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(existing) = existing else { return Ok(None) };
    if !existing.is_active {
        return Err(AuthError::internal("oidc: existing user is disabled"));
    }
    if !input.email_verified {
        return Err(AuthError::internal("oidc: email claim is not verified"));
    }
    if !options.allow_existing_email_link {
        return Err(AuthError::email_link_required(existing.id, existing.email.clone()));
    }
    if options.target_user_id.is_some_and(|target| existing.id != target) {
        return Err(AuthError::internal("oidc: email does not match the confirmed user"));
    }
    Ok(Some(existing))
}

async fn upsert_oidc_user(
    tx: &mut sqlx::PgConnection,
    input: &SyncOidcUserInput,
    existing: Option<UserRow>,
) -> AuthResult<UserRow> {
    let external_idp = serde_json::to_value(UserExternalIdp {
        issuer: input.issuer.clone(),
        subject: input.subject.clone(),
    })
    .unwrap_or_default();
    if let Some(user) = existing {
        sqlx::query(
            "UPDATE users SET external_idp = $2, updated_at = now(), \
             display_name = COALESCE(display_name, $3) WHERE id = $1",
        )
        .bind(user.id)
        .bind(external_idp)
        .bind(input.display_name.clone())
        .execute(&mut *tx)
        .await?;
        return Ok(user);
    }
    let Some(email) = &input.email else {
        return Err(AuthError::internal("oidc: email claim is required to create a user"));
    };
    if !input.email_verified {
        return Err(AuthError::internal("oidc: email claim is not verified"));
    }
    let username = unique_username_in_tx(
        tx,
        input.username.as_deref(),
        email_local_part(email, &input.subject),
    )
    .await?;
    let user = sqlx::query_as(
        "INSERT INTO users (email, username, display_name, password_hash, external_idp) \
         VALUES ($1,$2,$3,NULL,$4) RETURNING *",
    )
    .bind(email)
    .bind(&username)
    .bind(input.display_name.clone().or_else(|| Some(username.clone())))
    .bind(external_idp)
    .fetch_one(&mut *tx)
    .await?;
    Ok(user)
}

async fn upsert_external_identity(
    tx: &mut sqlx::PgConnection,
    input: &SyncOidcUserInput,
    user_id: Uuid,
) -> AuthResult<()> {
    let identity: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO external_identities (provider, issuer, subject, user_id, email, last_login_at) \
         VALUES ($1,$2,$3,$4,$5,now()) \
         ON CONFLICT (provider, issuer, subject) DO UPDATE SET \
           email = $5, last_login_at = now(), updated_at = now() \
         WHERE external_identities.user_id = $4 RETURNING user_id",
    )
    .bind(OIDC_PROVIDER)
    .bind(&input.issuer)
    .bind(&input.subject)
    .bind(user_id)
    .bind(&input.email)
    .fetch_optional(&mut *tx)
    .await?;
    if identity.map(|(id,)| id) != Some(user_id) {
        return Err(AuthError::internal("oidc: identity is linked to another user"));
    }
    Ok(())
}

async fn ensure_org_memberships(
    tx: &mut sqlx::PgConnection,
    user_id: Uuid,
    valid_grants: &[(OidcGroupGrant, Uuid)],
) -> AuthResult<()> {
    let mut org_ids: Vec<Uuid> = valid_grants.iter().map(|(_, org_id)| *org_id).collect();
    org_ids.sort();
    org_ids.dedup();
    if org_ids.is_empty() {
        return Ok(());
    }
    let mut builder =
        sqlx::QueryBuilder::<sqlx::Postgres>::new("INSERT INTO memberships (org_id, user_id) ");
    builder.push_values(org_ids, |mut row, org_id| {
        row.push_bind(org_id).push_bind(user_id);
    });
    builder.push(" ON CONFLICT DO NOTHING");
    builder.build().execute(&mut *tx).await?;
    Ok(())
}

struct SyncMembership {
    org_id: Uuid,
    group_id: Uuid,
}

async fn resolve_managed_group(
    tx: &mut sqlx::PgConnection,
    issuer: &str,
    grant: &OidcGroupGrant,
    org_id: Uuid,
) -> AuthResult<Uuid> {
    let external_key = managed_group_external_key(issuer, &grant.group);
    let existing: Option<(Uuid, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, managed_by, external_key FROM groups WHERE org_id = $1 AND slug = $2 LIMIT 1",
    )
    .bind(org_id)
    .bind(&grant.group)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((id, managed_by, stored_key)) = existing {
        if managed_by.as_deref() != Some(OIDC_PROVIDER)
            || stored_key.as_deref() != Some(external_key.as_str())
        {
            return Err(AuthError::internal(
                "oidc: mapped group slug collides with an existing local group",
            ));
        }
        return Ok(id);
    }
    let (group_id,) = sqlx::query_as(
        "INSERT INTO groups (org_id, slug, display_name, managed_by, external_key) \
         VALUES ($1,$2,$3,$4,$5) RETURNING id",
    )
    .bind(org_id)
    .bind(&grant.group)
    .bind(&grant.group)
    .bind(OIDC_PROVIDER)
    .bind(external_key)
    .fetch_one(&mut *tx)
    .await?;
    Ok(group_id)
}

async fn replace_managed_group_memberships(
    tx: &mut sqlx::PgConnection,
    input: &SyncOidcUserInput,
    user_id: Uuid,
    valid_grants: &[(OidcGroupGrant, Uuid)],
) -> AuthResult<()> {
    sqlx::query(
        "DELETE FROM group_memberships WHERE source = $1 AND provider = $1 AND external_key = $2 \
         AND user_id = $3",
    )
    .bind(OIDC_PROVIDER)
    .bind(&input.issuer)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let mut memberships = Vec::new();
    for (grant, org_id) in valid_grants {
        let group_id = resolve_managed_group(tx, &input.issuer, grant, *org_id).await?;
        memberships.push(SyncMembership { org_id: *org_id, group_id });
    }
    if memberships.is_empty() {
        return Ok(());
    }
    let mut builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "INSERT INTO group_memberships \
         (org_id, group_id, user_id, source, provider, external_key) ",
    );
    builder.push_values(memberships, |mut row, membership| {
        row.push_bind(membership.org_id)
            .push_bind(membership.group_id)
            .push_bind(user_id)
            .push_bind(OIDC_PROVIDER)
            .push_bind(OIDC_PROVIDER)
            .push_bind(&input.issuer);
    });
    builder.push(" ON CONFLICT DO NOTHING");
    builder.build().execute(&mut *tx).await?;
    Ok(())
}

/// Sync (link or provision) the OIDC user and their managed-group
/// memberships (`syncOidcUser`).
pub async fn sync_oidc_user(
    db: &Db,
    input: &SyncOidcUserInput,
    options: &SyncOidcUserOptions,
) -> AuthResult<SyncedOidcUser> {
    let valid_grants = resolve_valid_grants(db, input).await?;
    if valid_grants.is_empty() && !input.grants.is_empty() {
        return Err(no_mapped_access_error(input));
    }

    let mut tx = db.pool().begin().await?;
    let mut existing = linked_oidc_user(&mut tx, input).await?;
    if existing.is_none() && valid_grants.is_empty() {
        return Err(no_mapped_access_error(input));
    }
    if existing.is_none() {
        existing = email_link_candidate(&mut tx, input, options).await?;
    }
    let user = upsert_oidc_user(&mut tx, input, existing).await?;
    upsert_external_identity(&mut tx, input, user.id).await?;
    ensure_org_memberships(&mut tx, user.id, &valid_grants).await?;
    replace_managed_group_memberships(&mut tx, input, user.id, &valid_grants).await?;
    tx.commit().await?;

    if valid_grants.is_empty() {
        return Err(no_mapped_access_error(input));
    }
    Ok(SyncedOidcUser { id: user.id, username: user.username })
}
fn email_local_part<'a>(email: &'a str, subject: &'a str) -> &'a str {
    email.split('@').next().unwrap_or(subject)
}

async fn unique_username_in_tx(
    tx: &mut sqlx::PgConnection,
    value: Option<&str>,
    fallback: &str,
) -> AuthResult<String> {
    let base = normalize_username(value, fallback);
    for i in 0..50 {
        let candidate = if i == 0 {
            base.clone()
        } else {
            format!("{}-{i}", base.chars().take(96).collect::<String>())
        };
        let existing: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM users WHERE username = $1 LIMIT 1")
                .bind(&candidate)
                .fetch_optional(&mut *tx)
                .await?;
        if existing.is_none() {
            return Ok(candidate);
        }
    }
    Ok(format!(
        "{}-{}",
        base.chars().take(80).collect::<String>(),
        &Uuid::new_v4().simple().to_string()[..12]
    ))
}

// Unused-in-this-module re-imports kept out; Principal/ResourceRef are used
// by sibling modules only.
const _: fn(&Principal) -> bool = |p| p.is_anonymous();
const _: fn(&ResourceRef) -> ResourceType = |r| r.r#type;

/// Provider-config helper mirroring how callers build it from env
/// (`AUTH_OIDC_*`).
pub fn provider_config_from_env(env: &config::Env) -> Option<OidcProviderConfig> {
    if !env.oidc.enabled {
        return None;
    }
    Some(OidcProviderConfig {
        issuer: env.oidc.issuer.clone()?,
        client_id: env.oidc.client_id.clone()?,
        client_secret: env.oidc.client_secret.clone(),
        scopes: env.oidc.scopes.clone(),
        group_claim: env.oidc.group_claim.clone(),
        group_mappings: env
            .oidc
            .group_mappings
            .iter()
            .map(|(idp_group, targets)| {
                (
                    idp_group.clone(),
                    targets
                        .iter()
                        .map(|target| super::types::OidcGroupMappingTarget {
                            org: target.org.clone(),
                            group: target.group.clone(),
                        })
                        .collect(),
                )
            })
            .collect(),
        email_claim: Some(env.oidc.email_claim.clone()).filter(|c| c != "email"),
        username_claim: Some(env.oidc.username_claim.clone()).filter(|c| c != "preferred_username"),
    })
}
