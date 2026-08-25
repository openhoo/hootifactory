//! Token grant validation: build the resource a grant targets and verify the
//! acting principal dominates every requested grant. Port of
//! `packages/auth/src/token-grants.ts`, including the rule that stored grant
//! patterns are matched verbatim against the requested scope string.

use uuid::Uuid;

use db::{Db, RepositoryRow};
use types::{PermissionKey, Principal, ResourceRef, ResourceType, TokenGrant};

use crate::authorize::authorize_permission;
use crate::error::AuthResult;
use crate::scope::scope_may_target_repo;

/// Build the `ResourceRef` a grant would be exercised against
/// (`resourceForGrant`). When a repository row is supplied its identity wins;
/// the grant's own pattern fills any gaps.
pub fn resource_for_grant(
    grant: &TokenGrant,
    org_id: &str,
    repo: Option<&RepositoryRow>,
) -> ResourceRef {
    let permission = grant.permission.as_str();
    let repository_id = repo.map(|r| r.id.to_string());
    let repository_name =
        repo.map(|r| Some(r.name.clone())).unwrap_or_default().or_else(|| grant.repository.clone());
    let visibility = repo.map(|r| match r.visibility {
        db::Visibility::Private => Some(types::Visibility::Private),
        db::Visibility::Public => Some(types::Visibility::Public),
    });

    if permission == "system.admin" || permission.starts_with("user.") {
        return ResourceRef::system();
    }
    if permission.starts_with("token.") {
        return ResourceRef {
            r#type: ResourceType::Token,
            org_id: Some(org_id.to_owned()),
            token_target: grant.token_target.or(Some(types::TokenTarget::Org)),
            token_id: grant.token_id.clone(),
            ..ResourceRef::system()
        };
    }
    if permission.starts_with("policy.") {
        return ResourceRef {
            r#type: ResourceType::Policy,
            org_id: Some(org_id.to_owned()),
            repository_id,
            repository_name,
            policy: grant.policy,
            visibility: visibility.flatten(),
            ..ResourceRef::system()
        };
    }
    if permission.starts_with("repository.") {
        return ResourceRef {
            r#type: ResourceType::Repository,
            org_id: Some(org_id.to_owned()),
            repository_id,
            repository_name,
            visibility: visibility.flatten(),
            ..ResourceRef::system()
        };
    }
    if permission.starts_with("package.") {
        return ResourceRef {
            r#type: ResourceType::Package,
            org_id: Some(org_id.to_owned()),
            repository_id,
            repository_name,
            package_name: grant.package.clone().or_else(|| Some("*".to_owned())),
            visibility: visibility.flatten(),
            ..ResourceRef::system()
        };
    }
    if permission.starts_with("artifact.") {
        return ResourceRef {
            r#type: ResourceType::Artifact,
            org_id: Some(org_id.to_owned()),
            repository_id,
            repository_name,
            artifact_ref: grant.artifact.clone().or_else(|| Some("*".to_owned())),
            visibility: visibility.flatten(),
            ..ResourceRef::system()
        };
    }
    ResourceRef {
        r#type: ResourceType::Org,
        org_id: Some(org_id.to_owned()),
        ..ResourceRef::system()
    }
}

/// Whether the principal may hold this permission on this resource — users
/// only; every other principal kind fails (`canGrantPermission`).
pub async fn can_grant_permission(
    db: &Db,
    principal: &Principal,
    permission: PermissionKey,
    resource: &ResourceRef,
) -> AuthResult<bool> {
    let Principal::User { .. } = principal else { return Ok(false) };
    Ok(authorize_permission(db, principal, permission, resource).await?.allowed)
}

/// Validate that every requested grant is within the acting user's own
/// access (`validateAssignablePermissionGrants`).
///
/// Granter authority must be checked in the same namespace runtime
/// enforcement uses: stored grant patterns are matched verbatim against the
/// requested scope string, so each matching repo is presented with exactly
/// the stored pattern as its resource name (falling back to the repo's own
/// name for repo-less grants). When no stored repo matches, the check runs
/// once against the bare pattern.
pub async fn validate_assignable_permission_grants(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
    grants: &[TokenGrant],
    allow_system_admin: bool,
) -> AuthResult<Result<(), String>> {
    let Principal::User { .. } = principal else {
        return Ok(Err("login required".to_owned()));
    };

    // Only load repos when any grant scopes by repository pattern.
    let org_repos: Vec<RepositoryRow> = if grants.iter().any(|grant| grant.repository.is_some()) {
        sqlx::query_as("SELECT * FROM repositories WHERE org_id = $1")
            .bind(org_id)
            .fetch_all(db.pool())
            .await?
    } else {
        Vec::new()
    };

    for grant in grants {
        if grant.permission == PermissionKey::SystemAdmin && !allow_system_admin {
            return Ok(Err("system.admin cannot be granted through this flow".to_owned()));
        }
        // Repos whose mount/name the grant pattern may target.
        let matching_repos: Vec<&RepositoryRow> = match &grant.repository {
            Some(pattern) => org_repos
                .iter()
                .filter(|repo| {
                    scope_may_target_repo(
                        pattern,
                        &crate::scope::TokenScopeRepository {
                            name: repo.name.clone(),
                            mount_path: repo.mount_path.clone(),
                        },
                    )
                })
                .collect(),
            None => vec![],
        };
        // `None` = "no concrete repo" target, mirroring `[undefined]`.
        let mut targets: Vec<Option<&RepositoryRow>> =
            matching_repos.into_iter().map(Some).collect();
        if targets.is_empty() {
            targets.push(None);
        }

        for repo in targets {
            // Present the stored pattern verbatim as the resource name so the
            // dominance check sees exactly what runtime enforcement will see.
            let mut named = repo.cloned();
            if let Some(named_repo) = named.as_mut()
                && let Some(pattern) = &grant.repository
            {
                named_repo.name = pattern.clone();
            }
            let resource = resource_for_grant(grant, &org_id.to_string(), named.as_ref());
            if !can_grant_permission(db, principal, grant.permission, &resource).await? {
                return Ok(Err(format!(
                    "cannot grant permission '{}' beyond your own access",
                    grant.permission
                )));
            }
        }
    }
    Ok(Ok(()))
}

/// Alias kept for TS-name parity (`validateTokenGrant`).
pub async fn validate_token_grant(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
    grants: &[TokenGrant],
) -> AuthResult<Result<(), String>> {
    validate_assignable_permission_grants(db, principal, org_id, grants, false).await
}
