//! DB-backed authorization: resolve grants, then apply the pure
//! [`crate::can`]. Port of `packages/auth/src/authorize.ts`, including the
//! per-request memoized authorizer (`createRequestAuthorizer`) and the
//! token-owner permission cap.

use std::collections::HashMap;
use std::sync::Arc;

use db::{Db, PermissionGrantRow};
use types::{Action, Decision, DenialCode, PermissionKey, Principal, ResourceRef, TokenPrincipal};

use crate::can::{CanInput, can};
use crate::error::AuthResult;
use crate::permission_grants::{permission_grants_for_token, permission_grants_for_user};
use crate::permissions::permission_for_action;

/// Resolve the grant rows relevant to a principal on a resource's org.
async fn grants_for_principal(
    db: &Db,
    principal: &Principal,
    resource: &ResourceRef,
) -> AuthResult<Vec<PermissionGrantRow>> {
    match principal {
        Principal::User { user_id, .. } => {
            permission_grants_for_user(
                db,
                *user_id,
                resource.org_id.as_deref().and_then(|s| s.parse().ok()),
            )
            .await
        }
        Principal::Token(token) => {
            permission_grants_for_token(
                db,
                token.token_id.parse().map_err(|_| {
                    crate::error::AuthError::internal("invalid token id in principal")
                })?,
            )
            .await
        }
        _ => Ok(Vec::new()),
    }
}

/// Effective grants for one principal/resource pair (`effectivePermissionGrantsFor`).
pub async fn effective_permission_grants_for(
    db: &Db,
    principal: &Principal,
    resource: &ResourceRef,
) -> AuthResult<Vec<PermissionGrantRow>> {
    grants_for_principal(db, principal, resource).await
}

/// Authorize a concrete permission key. Tokens are additionally capped by
/// their owner's current grants: a token can never outlive its owner's access.
pub async fn authorize_permission(
    db: &Db,
    principal: &Principal,
    permission: PermissionKey,
    resource: &ResourceRef,
) -> AuthResult<Decision> {
    let grants = grants_for_principal(db, principal, resource).await?;
    let decision = can(CanInput {
        principal,
        action: None,
        permission: Some(permission),
        resource,
        grants: &grants,
    })?;

    let Some(owner_id) = owner_id_of(principal) else { return Ok(decision) };

    let owner_grants = permission_grants_for_user(
        db,
        owner_id,
        resource.org_id.as_deref().and_then(|s| s.parse().ok()),
    )
    .await?;
    let owner_principal =
        Principal::User { user_id: owner_id, username: owner_username(principal) };
    let owner_decision = can(CanInput {
        principal: &owner_principal,
        action: None,
        permission: Some(permission),
        resource,
        grants: &owner_grants,
    })?;
    if owner_decision.allowed {
        return Ok(decision);
    }
    Ok(Decision::deny(
        DenialCode::InsufficientScope,
        "token owner no longer has the required permission",
    ))
}

fn owner_id_of(principal: &Principal) -> Option<uuid::Uuid> {
    match principal {
        Principal::Token(token) => token.owner_user_id.as_deref().and_then(|s| s.parse().ok()),
        _ => None,
    }
}

fn owner_username(principal: &Principal) -> String {
    match principal {
        Principal::Token(token) => token.owner_username.clone(),
        _ => None,
    }
    .unwrap_or_else(|| "token-owner".to_owned())
}

/// DB-backed authorization for a generic action (`authorize`).
pub async fn authorize(
    db: &Db,
    principal: &Principal,
    action: Action,
    resource: &ResourceRef,
) -> AuthResult<Decision> {
    let permission = permission_for_action(action, resource);
    let grants = grants_for_principal(db, principal, resource).await?;
    let decision = can(CanInput {
        principal,
        action: Some(action),
        permission: Some(permission),
        resource,
        grants: &grants,
    })?;

    let Some(owner_id) = owner_id_of(principal) else { return Ok(decision) };

    // Owner cap: mirror of authorizePermission above for the action form.
    let owner_grants = permission_grants_for_user(
        db,
        owner_id,
        resource.org_id.as_deref().and_then(|s| s.parse().ok()),
    )
    .await?;
    let owner_principal =
        Principal::User { user_id: owner_id, username: owner_username(principal) };
    let owner_decision = can(CanInput {
        principal: &owner_principal,
        action: Some(action),
        permission: Some(permission),
        resource,
        grants: &owner_grants,
    })?;
    if owner_decision.allowed {
        return Ok(decision);
    }
    Ok(Decision::deny(
        DenialCode::InsufficientScope,
        "token owner no longer has the required permission",
    ))
}

fn principal_permission_cache_key(principal: &Principal) -> String {
    match principal {
        Principal::Anonymous => "anonymous".to_owned(),
        Principal::User { user_id, .. } => format!("user:{user_id}"),
        Principal::Token(token) => {
            format!("token:{}:{}", token.token_id, token.owner_user_id.clone().unwrap_or_default())
        }
        Principal::RegistryToken { subject, .. } => format!("registry:{subject}"),
    }
}

fn resource_permission_cache_key(
    principal: &Principal,
    permission: PermissionKey,
    resource: &ResourceRef,
) -> String {
    [
        principal_permission_cache_key(principal),
        permission.to_string(),
        resource.org_id.clone().unwrap_or_default(),
        resource.repository_id.clone().unwrap_or_default(),
        resource.repository_name.clone().unwrap_or_default(),
        resource.package_name.clone().unwrap_or_default(),
        resource.artifact_ref.clone().unwrap_or_default(),
        resource.policy.map(|p| p.to_string()).unwrap_or_default(),
        resource.token_target.map(|t| t.to_string()).unwrap_or_default(),
        resource.token_id.clone().unwrap_or_default(),
    ]
    .join("\0")
}

/// Per-request memoized authorizer (`createRequestAuthorizer`). One instance
/// is created per request; identical `(action, resource)` checks reuse the
/// first decision without re-consulting the database.
pub struct Authorizer<'a> {
    db: &'a Db,
    principal: &'a Principal,
    decisions: std::sync::Mutex<HashMap<String, Decision>>,
    resources: std::sync::Mutex<HashMap<String, (Action, ResourceRef)>>,
}

impl<'a> Authorizer<'a> {
    pub fn new(db: &'a Db, principal: &'a Principal) -> Self {
        Self {
            db,
            principal,
            decisions: std::sync::Mutex::new(HashMap::new()),
            resources: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Memoized `authorize(action, resource)`.
    pub async fn decide(&self, action: Action, resource: &ResourceRef) -> AuthResult<Decision> {
        let permission = permission_for_action(action, resource);
        let key = resource_permission_cache_key(self.principal, permission, resource);
        if let Some(decision) =
            self.decisions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key)
        {
            return Ok(decision.clone());
        }
        self.resources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.clone(), (action, resource.clone()));
        let decision = authorize(self.db, self.principal, action, resource).await?;
        self.decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, decision.clone());
        Ok(decision)
    }
}

impl std::fmt::Debug for Authorizer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorizer").finish_non_exhaustive()
    }
}

/// Convenience alias matching how the api layer will hold it per request.
pub type SharedAuthorizer<'a> = Arc<Authorizer<'a>>;

/// Helper mirroring `authorizePermission`'s synthetic-owner construction so
/// tests and callers can build user principals for token owners.
pub fn token_owner_principal(token: &TokenPrincipal) -> Option<Principal> {
    token.owner_user_id.as_deref().and_then(|id| uuid::Uuid::parse_str(id).ok()).map(|user_id| {
        Principal::User {
            user_id,
            username: token.owner_username.clone().unwrap_or_else(|| "token-owner".to_owned()),
        }
    })
}
