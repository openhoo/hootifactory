//! Permission catalog, generic-action mapping, and the implication graph.
//! Port of `packages/auth/src/permissions.ts`. The 38-key order comes from
//! `types::PERMISSION_KEYS` and is contract-pinned.

use types::{Action, PermissionKey, ResourceRef, ResourceType};

/// All 38 permission keys in canonical order (`PERMISSION_KEYS`).
pub const PERMISSIONS: &[PermissionKey] = PermissionKey::ALL;

/// Human-readable description per permission key (wire parity with TS
/// `PERMISSION_DESCRIPTIONS`).
pub fn permission_description(permission: PermissionKey) -> &'static str {
    match permission {
        PermissionKey::SystemAdmin => "Unrestricted global administration.",
        PermissionKey::OrgRead => "Read organization metadata.",
        PermissionKey::OrgUpdate => "Update organization metadata.",
        PermissionKey::OrgDelete => "Delete organizations.",
        PermissionKey::OrgMemberRead => "List organization members.",
        PermissionKey::OrgMemberManage => "Add, update, and remove organization members.",
        PermissionKey::UserRead => "Read user profiles.",
        PermissionKey::UserCreate => "Create users.",
        PermissionKey::UserUpdate => "Update user profiles.",
        PermissionKey::UserDeactivate => "Deactivate or reactivate users.",
        PermissionKey::UserResetPassword => "Start admin password setup or reset flows.",
        PermissionKey::GroupRead => "Read groups.",
        PermissionKey::GroupCreate => "Create groups.",
        PermissionKey::GroupUpdate => "Update groups.",
        PermissionKey::GroupDelete => "Delete groups.",
        PermissionKey::GroupMemberManage => "Add and remove group members.",
        PermissionKey::GroupPermissionManage => "Update group permissions.",
        PermissionKey::PermissionRead => "Inspect effective permissions.",
        PermissionKey::PermissionGrant => "Grant or revoke permissions.",
        PermissionKey::RepositoryRead => "Read repository metadata and contents.",
        PermissionKey::RepositoryCreate => "Create repositories.",
        PermissionKey::RepositoryUpdate => "Update repository metadata and configuration.",
        PermissionKey::RepositoryWrite => "Publish repository content.",
        PermissionKey::RepositoryDelete => "Delete repository content or repositories.",
        PermissionKey::RepositoryPermissionManage => "Update repository-scoped access.",
        PermissionKey::PackageRead => "Read packages.",
        PermissionKey::PackageWrite => "Publish or update packages.",
        PermissionKey::PackageDelete => "Delete packages.",
        PermissionKey::ArtifactRead => "Read artifacts.",
        PermissionKey::ArtifactWrite => "Publish or update artifacts.",
        PermissionKey::ArtifactDelete => "Delete artifacts.",
        PermissionKey::PolicyRead => "Read governance policies and scan findings.",
        PermissionKey::PolicyWrite => "Create or update governance policies.",
        PermissionKey::PolicyDelete => "Delete governance policies.",
        PermissionKey::TokenRead => "Read token metadata.",
        PermissionKey::TokenCreate => "Create tokens.",
        PermissionKey::TokenRotate => "Rotate tokens.",
        PermissionKey::TokenRevoke => "Revoke tokens.",
    }
}

/// `isGenericAction(value)` — every `Action` variant is a valid generic action.
pub fn is_generic_action(value: &str) -> bool {
    matches!(value, "read" | "write" | "delete" | "admin")
}

fn resource_permission_prefix(resource_type: ResourceType) -> &'static str {
    match resource_type {
        ResourceType::System => "system",
        ResourceType::Package => "package",
        ResourceType::Artifact => "artifact",
        ResourceType::Policy => "policy",
        ResourceType::Token => "token",
        ResourceType::Repository => "repository",
        ResourceType::Org => "org",
    }
}

/// Map a generic action on a resource to the concrete permission key.
pub fn permission_for_action(action: Action, resource: &ResourceRef) -> PermissionKey {
    use Action::{Admin, Delete, Read, Write};
    if resource.r#type == ResourceType::System {
        return PermissionKey::SystemAdmin;
    }
    if resource.r#type == ResourceType::Token {
        return match action {
            Read => PermissionKey::TokenRead,
            Write => PermissionKey::TokenRotate,
            Delete => PermissionKey::TokenRevoke,
            Admin => PermissionKey::TokenCreate,
        };
    }
    if resource.r#type == ResourceType::Org {
        return match action {
            Read => PermissionKey::OrgRead,
            Delete => PermissionKey::OrgDelete,
            _ => PermissionKey::OrgUpdate,
        };
    }
    if resource.r#type == ResourceType::Repository {
        return match action {
            Read => PermissionKey::RepositoryRead,
            Write => PermissionKey::RepositoryWrite,
            Delete => PermissionKey::RepositoryDelete,
            Admin => PermissionKey::RepositoryPermissionManage,
        };
    }
    if resource.r#type == ResourceType::Policy {
        return match action {
            Read => PermissionKey::PolicyRead,
            Delete => PermissionKey::PolicyDelete,
            _ => PermissionKey::PolicyWrite,
        };
    }
    let prefix = resource_permission_prefix(resource.r#type);
    let suffix = if action == Admin { "write" } else { action.as_str() };
    // The remaining types are package/artifact; their prefix+suffix always
    // parses back into a known key.
    format!("{prefix}.{suffix}").parse().unwrap_or(PermissionKey::OrgRead)
}

/// Direct implication edges (`DIRECT_PERMISSION_IMPLICATIONS`).
fn direct_permission_implies(granted: PermissionKey) -> &'static [PermissionKey] {
    use PermissionKey::*;
    match granted {
        OrgMemberManage => &[OrgMemberRead],
        GroupCreate | GroupUpdate | GroupDelete | GroupMemberManage => &[GroupRead],
        PermissionGrant => &[PermissionRead],
        UserCreate | UserUpdate | UserDeactivate | UserResetPassword => &[UserRead],
        RepositoryCreate | RepositoryUpdate => &[RepositoryRead],
        RepositoryWrite => &[RepositoryRead, PackageWrite, ArtifactWrite],
        RepositoryDelete => &[RepositoryRead, PackageDelete, ArtifactDelete],
        RepositoryPermissionManage => &[RepositoryRead],
        RepositoryRead => &[PackageRead, ArtifactRead],
        PackageWrite | PackageDelete => &[PackageRead],
        ArtifactWrite | ArtifactDelete => &[ArtifactRead],
        PolicyWrite | PolicyDelete => &[PolicyRead],
        TokenRotate | TokenRevoke => &[TokenRead],
        _ => &[],
    }
}

/// Whether holding `granted` satisfies a requirement for `required`.
/// `system.admin` implies everything.
pub fn permission_implies(granted: PermissionKey, required: PermissionKey) -> bool {
    implies_seen(granted, required, &mut std::collections::HashSet::new())
}

fn implies_seen(
    granted: PermissionKey,
    required: PermissionKey,
    seen: &mut std::collections::HashSet<PermissionKey>,
) -> bool {
    if granted == PermissionKey::SystemAdmin {
        return true;
    }
    if granted == required {
        return true;
    }
    if !seen.insert(granted) {
        return false;
    }
    direct_permission_implies(granted).iter().any(|&implied| implies_seen(implied, required, seen))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validates_permission_keys_without_accepting_arbitrary_strings() {
        // Port of packages/auth/src/permissions.test.ts.
        assert!("repository.read".parse::<PermissionKey>().is_ok());
        assert!("system.admin".parse::<PermissionKey>().is_ok());
        assert!("toString".parse::<PermissionKey>().is_err());
        assert_eq!(PERMISSIONS.len(), 38);
    }

    #[test]
    fn maps_generic_actions_to_resource_permissions() {
        let repo = ResourceRef { r#type: ResourceType::Repository, ..ResourceRef::system() };
        assert_eq!(permission_for_action(Action::Read, &repo), PermissionKey::RepositoryRead);
        assert_eq!(
            permission_for_action(Action::Admin, &repo),
            PermissionKey::RepositoryPermissionManage
        );

        let token = ResourceRef { r#type: ResourceType::Token, ..ResourceRef::system() };
        assert_eq!(permission_for_action(Action::Write, &token), PermissionKey::TokenRotate);

        let package = ResourceRef { r#type: ResourceType::Package, ..ResourceRef::system() };
        assert_eq!(permission_for_action(Action::Admin, &package), PermissionKey::PackageWrite);
        let artifact = ResourceRef { r#type: ResourceType::Artifact, ..ResourceRef::system() };
        assert_eq!(permission_for_action(Action::Delete, &artifact), PermissionKey::ArtifactDelete);
    }

    #[test]
    fn compares_permission_implication() {
        assert!(permission_implies(PermissionKey::SystemAdmin, PermissionKey::GroupDelete));
        assert!(permission_implies(PermissionKey::RepositoryWrite, PermissionKey::RepositoryRead));
        assert!(permission_implies(PermissionKey::RepositoryWrite, PermissionKey::PackageWrite));
        assert!(permission_implies(PermissionKey::RepositoryWrite, PermissionKey::PackageRead));
        assert!(permission_implies(PermissionKey::RepositoryWrite, PermissionKey::ArtifactRead));
        assert!(!permission_implies(PermissionKey::RepositoryRead, PermissionKey::RepositoryWrite));
        // system.admin implies every permission (can.test.ts matrix).
        assert!(permission_implies(PermissionKey::SystemAdmin, PermissionKey::RepositoryDelete));
        assert!(permission_implies(PermissionKey::SystemAdmin, PermissionKey::UserDeactivate));
        assert!(permission_implies(PermissionKey::RepositoryDelete, PermissionKey::ArtifactDelete));
        // Cycles cannot loop forever thanks to the seen set.
        assert!(!permission_implies(PermissionKey::OrgRead, PermissionKey::SystemAdmin));
    }

    #[test]
    fn descriptions_cover_every_key() {
        for key in PERMISSIONS {
            assert!(!permission_description(*key).is_empty());
        }
    }
}
