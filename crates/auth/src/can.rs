//! Pure authorization decision. Port of `packages/auth/src/can.ts`.
//! DB-backed subject/group/token grant resolution happens in
//! [`crate::authorize`], which then calls [`can`].

use db::PermissionGrantRow;
use types::{
    Action, Decision, DenialCode, PermissionKey, Principal, ResourceRef, ResourceType, Visibility,
};

use crate::permission_grants::permission_grants_allow;
use crate::permissions::permission_for_action;

/// Inputs to a pure `can()` decision (`CanInput`).
#[derive(Debug)]
pub struct CanInput<'a> {
    pub principal: &'a Principal,
    pub action: Option<Action>,
    pub permission: Option<PermissionKey>,
    pub resource: &'a ResourceRef,
    pub grants: &'a [PermissionGrantRow],
}

fn required_permission(input: &CanInput<'_>) -> Result<PermissionKey, crate::error::AuthError> {
    if let Some(permission) = input.permission {
        return Ok(permission);
    }
    match input.action {
        Some(action) => Ok(permission_for_action(action, input.resource)),
        None => Err(crate::error::AuthError::internal("action or permission is required")),
    }
}

fn deny_permission(permission: PermissionKey) -> Decision {
    Decision::deny(DenialCode::InsufficientScope, format!("permission '{permission}' is required"))
}

const ANONYMOUS_PUBLIC_READ_TYPES: &[ResourceType] =
    &[ResourceType::Repository, ResourceType::Package, ResourceType::Artifact];
const PUBLIC_READ_PERMISSIONS: &[PermissionKey] =
    &[PermissionKey::RepositoryRead, PermissionKey::PackageRead, PermissionKey::ArtifactRead];

/// The pure decision function. Returns an error only when neither `action`
/// nor `permission` was supplied (the TS throw).
pub fn can(input: CanInput<'_>) -> Result<Decision, crate::error::AuthError> {
    let permission = required_permission(&input)?;

    if let Principal::Anonymous = input.principal {
        let public_read = PUBLIC_READ_PERMISSIONS.contains(&permission)
            && input.resource.visibility == Some(Visibility::Public)
            && ANONYMOUS_PUBLIC_READ_TYPES.contains(&input.resource.r#type);
        return Ok(if public_read {
            Decision::ALLOW
        } else {
            Decision::deny(DenialCode::Unauthenticated, "authentication required")
        });
    }

    if let Principal::RegistryToken { subject: _, access } = input.principal {
        let Some(action) = input.action else {
            return Ok(deny_permission(permission));
        };
        let name = input.resource.repository_name.as_deref();
        let granted = name.is_some_and(|name| {
            access.iter().any(|a| {
                a.r#type == "repository"
                    && a.name == name
                    && (a.actions.iter().any(|act| act == action.as_str())
                        || a.actions.iter().any(|act| act == "*"))
            })
        });
        return Ok(if granted {
            Decision::ALLOW
        } else {
            Decision::deny(
                DenialCode::InsufficientScope,
                format!("token does not grant '{}' on {}", action, name.unwrap_or("?")),
            )
        });
    }

    if let Principal::Token(token) = input.principal
        && let Some(org_id) = &input.resource.org_id
        && token.org_id != *org_id
    {
        return Ok(Decision::deny(DenialCode::CrossOrg, "token not valid for this organization"));
    }

    if permission_grants_allow(input.grants, permission, input.resource) {
        return Ok(Decision::ALLOW);
    }

    Ok(deny_permission(permission))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use types::TokenPrincipal;
    use uuid::Uuid;

    fn org_a() -> String {
        "11111111-1111-4111-8111-111111111111".to_owned()
    }
    fn org_b() -> String {
        "22222222-2222-4222-8222-222222222222".to_owned()
    }
    fn user_u1() -> Uuid {
        Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap()
    }
    fn token_t1() -> Uuid {
        Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap()
    }

    fn anon() -> Principal {
        Principal::Anonymous
    }
    fn user() -> Principal {
        Principal::User { user_id: user_u1(), username: "alice".to_owned() }
    }
    fn token_scoped() -> Principal {
        Principal::Token(Arc::new(TokenPrincipal {
            token_id: token_t1().to_string(),
            org_id: org_a(),
            owner_user_id: Some(user_u1().to_string()),
            owner_username: None,
            name: None,
            grants: vec![],
            is_robot: false,
        }))
    }

    fn grant() -> PermissionGrantRow {
        PermissionGrantRow {
            id: Uuid::new_v4(),
            org_id: Some(Uuid::parse_str(&org_a()).unwrap()),
            user_id: Some(user_u1()),
            group_id: None,
            token_id: None,
            permission: "repository.write".to_owned(),
            repository_id: None,
            repository_pattern: Some("acme/*".to_owned()),
            package_pattern: None,
            artifact_pattern: None,
            policy: None,
            token_target: None,
            target_token_id: None,
            granted_by_user_id: None,
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn repo_resource(org: &str, name: &str) -> ResourceRef {
        ResourceRef {
            r#type: ResourceType::Repository,
            org_id: Some(org.to_owned()),
            repository_name: Some(name.to_owned()),
            ..ResourceRef::system()
        }
    }

    #[test]
    fn anonymous_public_reads() {
        // Port of packages/auth/src/can.test.ts (anonymous block).
        let public_repo = ResourceRef {
            visibility: Some(Visibility::Public),
            ..repo_resource(&org_a(), "acme/app")
        };
        assert!(
            can(CanInput {
                principal: &anon(),
                action: Some(Action::Read),
                permission: None,
                resource: &public_repo,
                grants: &[],
            })
            .unwrap()
            .allowed
        );

        let public_pkg = ResourceRef {
            r#type: ResourceType::Package,
            visibility: Some(Visibility::Public),
            org_id: Some(org_a()),
            repository_name: Some("acme/app".to_owned()),
            package_name: Some("demo".to_owned()),
            ..ResourceRef::system()
        };
        assert!(
            can(CanInput {
                principal: &anon(),
                action: None,
                permission: Some(PermissionKey::PackageRead),
                resource: &public_pkg,
                grants: &[],
            })
            .unwrap()
            .allowed
        );
    }

    #[test]
    fn public_visibility_does_not_leak_policy_metadata() {
        let policy_res = ResourceRef {
            r#type: ResourceType::Policy,
            org_id: Some(org_a()),
            policy: Some(types::PolicyName::Scan),
            visibility: Some(Visibility::Public),
            repository_name: Some("acme/app".to_owned()),
            ..ResourceRef::system()
        };
        let d = can(CanInput {
            principal: &anon(),
            action: Some(Action::Read),
            permission: None,
            resource: &policy_res,
            grants: &[],
        })
        .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.code, Some(DenialCode::Unauthenticated));
    }

    #[test]
    fn private_reads_require_authentication_with_401() {
        let private_repo = ResourceRef {
            visibility: Some(Visibility::Private),
            ..repo_resource(&org_a(), "acme/app")
        };
        let d = can(CanInput {
            principal: &anon(),
            action: Some(Action::Read),
            permission: None,
            resource: &private_repo,
            grants: &[],
        })
        .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.code, Some(DenialCode::Unauthenticated));
        assert_eq!(crate::principal::http_status_for_denial(&d), 401);
    }

    #[test]
    fn tokens_are_bound_to_their_org() {
        let res = repo_resource(&org_b(), "acme/app");
        let mut g = grant();
        g.token_id = Some(token_t1());
        g.user_id = None;
        let d = can(CanInput {
            principal: &token_scoped(),
            action: Some(Action::Read),
            permission: None,
            resource: &res,
            grants: &[g],
        })
        .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.code, Some(DenialCode::CrossOrg));
        assert_eq!(crate::principal::http_status_for_denial(&d), 403);
    }

    #[test]
    fn matching_scoped_grants_allow_and_mismatches_deny() {
        let mut g = grant();
        g.token_id = Some(token_t1());
        g.user_id = None;

        let ok = can(CanInput {
            principal: &token_scoped(),
            action: Some(Action::Write),
            resource: &repo_resource(&org_a(), "acme/app"),
            grants: &[g.clone()],
            permission: None,
        })
        .unwrap();
        assert!(ok.allowed);

        let denied = can(CanInput {
            principal: &token_scoped(),
            action: Some(Action::Write),
            resource: &repo_resource(&org_a(), "other/app"),
            grants: &[g],
            permission: None,
        })
        .unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.code, Some(DenialCode::InsufficientScope));
    }

    #[test]
    fn user_permissions_are_grant_based() {
        let ok = can(CanInput {
            principal: &user(),
            action: Some(Action::Write),
            resource: &repo_resource(&org_a(), "acme/app"),
            grants: &[grant()],
            permission: None,
        })
        .unwrap();
        assert!(ok.allowed);

        let denied = can(CanInput {
            principal: &user(),
            action: Some(Action::Delete),
            resource: &repo_resource(&org_a(), "acme/app"),
            grants: &[grant()],
            permission: None,
        })
        .unwrap();
        assert!(!denied.allowed);
    }

    fn registry(access: &[(&str, &str, &[&str])]) -> Principal {
        Principal::RegistryToken {
            subject: "ci".to_owned(),
            access: access
                .iter()
                .map(|(t, n, acts)| types::RegistryAccess {
                    r#type: (*t).to_owned(),
                    name: (*n).to_owned(),
                    actions: acts.iter().map(|a| (*a).to_owned()).collect(),
                })
                .collect(),
        }
    }

    #[test]
    fn registry_token_allows_claimed_action_on_matching_repository() {
        let p = registry(&[("repository", "acme/app", &["read"])]);
        assert!(
            can(CanInput {
                principal: &p,
                action: Some(Action::Read),
                permission: None,
                resource: &repo_resource("", "acme/app"),
                grants: &[],
            })
            .unwrap()
            .allowed
        );
    }

    #[test]
    fn registry_token_denies_unclaimed_action() {
        let p = registry(&[("repository", "acme/app", &["read"])]);
        let d = can(CanInput {
            principal: &p,
            action: Some(Action::Write),
            permission: None,
            resource: &repo_resource("", "acme/app"),
            grants: &[],
        })
        .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.code, Some(DenialCode::InsufficientScope));
    }

    #[test]
    fn wildcard_registry_claim_grants_any_action() {
        let p = registry(&[("repository", "acme/app", &["*"])]);
        for action in [Action::Write, Action::Delete] {
            assert!(
                can(CanInput {
                    principal: &p,
                    action: Some(action),
                    permission: None,
                    resource: &repo_resource("", "acme/app"),
                    grants: &[],
                })
                .unwrap()
                .allowed
            );
        }
    }

    #[test]
    fn registry_token_denies_name_mismatch_and_empty_access() {
        let p = registry(&[("repository", "acme/app", &["read"])]);
        assert!(
            !can(CanInput {
                principal: &p,
                action: Some(Action::Read),
                permission: None,
                resource: &repo_resource("", "acme/other"),
                grants: &[],
            })
            .unwrap()
            .allowed
        );
        let empty = registry(&[]);
        assert!(
            !can(CanInput {
                principal: &empty,
                action: Some(Action::Read),
                permission: None,
                resource: &repo_resource("", "acme/app"),
                grants: &[],
            })
            .unwrap()
            .allowed
        );
    }
}
