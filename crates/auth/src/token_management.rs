//! Token management decisions: who may read/rotate/revoke which tokens, and
//! which tokens are visible to a principal. Port of
//! `packages/auth/src/token-management.ts`.

use uuid::Uuid;

use db::{ApiTokenRow, Db};
use types::{Action, Decision, DenialCode, PermissionKey, Principal, ResourceRef, ResourceType};

use crate::authorize::{authorize, authorize_permission};
use crate::error::AuthResult;
use crate::tokens::{ApiTokenWithOwner, list_org_tokens, list_org_tokens_owned_by};

/// Who performed a token action (`TokenActor`).
#[derive(Debug, Clone, Default)]
pub struct PrincipalActor {
    pub user_id: Option<Uuid>,
    pub token_id: Option<Uuid>,
}

/// Derive the actor fields from a Principal (`principalActor`).
pub fn principal_actor(principal: &Principal) -> PrincipalActor {
    match principal {
        Principal::User { user_id, .. } => {
            PrincipalActor { user_id: Some(*user_id), token_id: None }
        }
        Principal::Token(token) => {
            PrincipalActor { user_id: None, token_id: token.token_id.parse().ok() }
        }
        _ => PrincipalActor::default(),
    }
}

fn unauthenticated() -> Decision {
    Decision::deny(DenialCode::Unauthenticated, "login required")
}

fn token_permission_for_action(action: Action) -> PermissionKey {
    match action {
        Action::Read => PermissionKey::TokenRead,
        Action::Write => PermissionKey::TokenRotate,
        Action::Delete => PermissionKey::TokenRevoke,
        Action::Admin => PermissionKey::TokenCreate,
    }
}

fn token_target_for(principal: &Principal, token: &ApiTokenRow) -> types::TokenTarget {
    let is_self = match principal {
        Principal::Token(token_principal) => token_principal.token_id == token.id.to_string(),
        Principal::User { user_id, .. } => token.owner_user_id == Some(*user_id),
        _ => false,
    };
    if is_self { types::TokenTarget::SelfTarget } else { types::TokenTarget::Org }
}

/// Outcome wrapper mirroring `TokenManagementResult<T>`:
/// `{ ok: true; value }` or `{ ok: false; decision }`.
#[derive(Debug)]
pub enum TokenManagementResult<T> {
    Ok(T),
    Denied(Decision),
}

impl<T> TokenManagementResult<T> {
    /// Unwrap the success value; panics on denial (test convenience only).
    pub fn expect(self, message: &str) -> T {
        match self {
            Self::Ok(value) => value,
            Self::Denied(decision) => {
                panic!("{message}: denied {:?}", decision.reason)
            }
        }
    }
}

/// Authorize one action on one token row (`tokenResourceDecision`).
pub async fn token_resource_decision(
    db: &Db,
    principal: &Principal,
    token: &ApiTokenRow,
    action: Action,
) -> AuthResult<Decision> {
    let resource = ResourceRef {
        r#type: ResourceType::Token,
        org_id: Some(token.org_id.to_string()),
        token_id: Some(token.id.to_string()),
        token_target: Some(token_target_for(principal, token)),
        ..ResourceRef::system()
    };
    authorize_permission(db, principal, token_permission_for_action(action), &resource).await
}

/// Whether the principal may create tokens in an org (`authorizeTokenCreation`).
pub async fn authorize_token_creation(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
) -> AuthResult<Decision> {
    if !matches!(principal, Principal::User { .. }) {
        return Ok(unauthenticated());
    }
    authorize_permission(
        db,
        principal,
        PermissionKey::TokenCreate,
        &ResourceRef {
            r#type: ResourceType::Token,
            org_id: Some(org_id.to_string()),
            token_target: Some(types::TokenTarget::Org),
            ..ResourceRef::system()
        },
    )
    .await
}

/// Validate requested grants for a token creation against the actor's own
/// access (`validateCreatedTokenGrant`).
pub async fn validate_created_token_grant(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
    grants: &[types::TokenGrant],
) -> AuthResult<TokenManagementResult<()>> {
    if !matches!(principal, Principal::User { .. }) {
        return Ok(TokenManagementResult::Denied(unauthenticated()));
    }
    match crate::token_grants::validate_assignable_permission_grants(
        db, principal, org_id, grants, false,
    )
    .await?
    {
        Ok(()) => Ok(TokenManagementResult::Ok(())),
        Err(error) => {
            Ok(TokenManagementResult::Denied(Decision::deny(DenialCode::Forbidden, error)))
        }
    }
}

/// Tokens visible to the principal in an org: all for `token.read @org`
/// holders, otherwise their own when they can read the org
/// (`visibleTokensForPrincipal`).
pub async fn visible_tokens_for_principal(
    db: &Db,
    principal: &Principal,
    org_id: Uuid,
) -> AuthResult<TokenManagementResult<Vec<ApiTokenWithOwner>>> {
    let admin_decision = authorize_permission(
        db,
        principal,
        PermissionKey::TokenRead,
        &ResourceRef {
            r#type: ResourceType::Token,
            org_id: Some(org_id.to_string()),
            token_target: Some(types::TokenTarget::Org),
            ..ResourceRef::system()
        },
    )
    .await?;
    if admin_decision.allowed {
        return Ok(TokenManagementResult::Ok(list_org_tokens(db, org_id).await?));
    }

    if let Principal::User { user_id, .. } = principal {
        let read_decision = authorize(
            db,
            principal,
            Action::Read,
            &ResourceRef {
                r#type: ResourceType::Org,
                org_id: Some(org_id.to_string()),
                ..ResourceRef::system()
            },
        )
        .await?;
        if !read_decision.allowed {
            return Ok(TokenManagementResult::Denied(read_decision));
        }
        return Ok(TokenManagementResult::Ok(
            list_org_tokens_owned_by(db, org_id, *user_id).await?,
        ));
    }

    Ok(TokenManagementResult::Denied(admin_decision))
}
