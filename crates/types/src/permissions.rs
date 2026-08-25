//! Permission vocabulary: `PERMISSION_KEYS`, `ACTIONS`, grants.
//! Ported from `packages/types/src/index.ts` — the 38 keys keep the exact
//! TS strings AND order (contract §4.1).

use crate::enums::wire_enum;

/// All 38 permission keys in canonical order (`PERMISSION_KEYS`).
pub const PERMISSION_KEYS: &[&str] = &[
    "system.admin",
    "org.read",
    "org.update",
    "org.delete",
    "org.member.read",
    "org.member.manage",
    "user.read",
    "user.create",
    "user.update",
    "user.deactivate",
    "user.reset_password",
    "group.read",
    "group.create",
    "group.update",
    "group.delete",
    "group.member.manage",
    "group.permission.manage",
    "permission.read",
    "permission.grant",
    "repository.read",
    "repository.create",
    "repository.update",
    "repository.write",
    "repository.delete",
    "repository.permission.manage",
    "package.read",
    "package.write",
    "package.delete",
    "artifact.read",
    "artifact.write",
    "artifact.delete",
    "policy.read",
    "policy.write",
    "policy.delete",
    "token.read",
    "token.create",
    "token.rotate",
    "token.revoke",
];

wire_enum! {
    /// Typed permission key; serializes to the exact `PERMISSION_KEYS` string.
    PermissionKey, "PermissionKey" {
        SystemAdmin => "system.admin",
        OrgRead => "org.read",
        OrgUpdate => "org.update",
        OrgDelete => "org.delete",
        OrgMemberRead => "org.member.read",
        OrgMemberManage => "org.member.manage",
        UserRead => "user.read",
        UserCreate => "user.create",
        UserUpdate => "user.update",
        UserDeactivate => "user.deactivate",
        UserResetPassword => "user.reset_password",
        GroupRead => "group.read",
        GroupCreate => "group.create",
        GroupUpdate => "group.update",
        GroupDelete => "group.delete",
        GroupMemberManage => "group.member.manage",
        GroupPermissionManage => "group.permission.manage",
        PermissionRead => "permission.read",
        PermissionGrant => "permission.grant",
        RepositoryRead => "repository.read",
        RepositoryCreate => "repository.create",
        RepositoryUpdate => "repository.update",
        RepositoryWrite => "repository.write",
        RepositoryDelete => "repository.delete",
        RepositoryPermissionManage => "repository.permission.manage",
        PackageRead => "package.read",
        PackageWrite => "package.write",
        PackageDelete => "package.delete",
        ArtifactRead => "artifact.read",
        ArtifactWrite => "artifact.write",
        ArtifactDelete => "artifact.delete",
        PolicyRead => "policy.read",
        PolicyWrite => "policy.write",
        PolicyDelete => "policy.delete",
        TokenRead => "token.read",
        TokenCreate => "token.create",
        TokenRotate => "token.rotate",
        TokenRevoke => "token.revoke",
    }
}

/// TS alias: `TokenAction = PermissionKey`.
pub type TokenAction = PermissionKey;

/// A scoped grant stored on a token (`PermissionGrant`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionGrant {
    pub permission: PermissionKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::enums::PolicyName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_target: Option<crate::enums::TokenTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
}

/// TS alias: `TokenGrant = PermissionGrant`.
pub type TokenGrant = PermissionGrant;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enums::{PolicyName, TokenTarget};

    #[test]
    fn permission_keys_match_ts_exactly() {
        // Order-sensitive port of the TS const array.
        assert_eq!(PERMISSION_KEYS.len(), 38);
        assert_eq!(
            PERMISSION_KEYS,
            [
                "system.admin",
                "org.read",
                "org.update",
                "org.delete",
                "org.member.read",
                "org.member.manage",
                "user.read",
                "user.create",
                "user.update",
                "user.deactivate",
                "user.reset_password",
                "group.read",
                "group.create",
                "group.update",
                "group.delete",
                "group.member.manage",
                "group.permission.manage",
                "permission.read",
                "permission.grant",
                "repository.read",
                "repository.create",
                "repository.update",
                "repository.write",
                "repository.delete",
                "repository.permission.manage",
                "package.read",
                "package.write",
                "package.delete",
                "artifact.read",
                "artifact.write",
                "artifact.delete",
                "policy.read",
                "policy.write",
                "policy.delete",
                "token.read",
                "token.create",
                "token.rotate",
                "token.revoke",
            ]
        );
    }

    #[test]
    fn permission_key_enum_covers_every_const_key() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(PermissionKey::ALL.len(), PERMISSION_KEYS.len());
        for key in PERMISSION_KEYS {
            let parsed: PermissionKey = key.parse()?;
            assert_eq!(parsed.as_str(), *key);
            assert_eq!(serde_json::to_string(&parsed)?, format!(r#""{key}""#));
        }
        assert!("nope".parse::<PermissionKey>().is_err());
        Ok(())
    }

    #[test]
    fn grant_serializes_like_the_ts_type() -> Result<(), Box<dyn std::error::Error>> {
        let json = serde_json::json!({
            "permission": "repository.write",
            "repository": "acme/app",
            "policy": "*",
            "tokenTarget": "self"
        });
        let grant: PermissionGrant = serde_json::from_value(json.clone())?;
        assert_eq!(grant.permission, PermissionKey::RepositoryWrite);
        assert_eq!(grant.repository.as_deref(), Some("acme/app"));
        assert_eq!(grant.policy, Some(PolicyName::Star));
        assert_eq!(grant.token_target, Some(TokenTarget::SelfTarget));
        assert_eq!(grant.package, None);
        // Round-trip keeps camelCase wire names and omits absent optionals.
        let out = serde_json::to_value(&grant)?;
        assert_eq!(out, json);
        assert!(out.get("tokenId").is_none());
        Ok(())
    }

    #[test]
    fn grant_rejects_unknown_permission() {
        assert!(serde_json::from_str::<PermissionGrant>(r#"{"permission":"repo.write"}"#).is_err());
    }
}
