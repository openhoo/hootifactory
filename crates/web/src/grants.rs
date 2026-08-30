//! Grant/permission helpers ported from `apps/web/src/lib/grants.ts` and
//! `features/tokens/pages.tsx`: the 14 token-grantable permission keys, the
//! repository-pattern scoping rule, and the caller-filtered grant options.

/// The token permission dropdown options (`TOKEN_PERMISSION_OPTIONS`) —
/// exactly the 14 grantable keys.
pub const TOKEN_PERMISSION_OPTIONS: [&str; 14] = [
    "org.read",
    "repository.read",
    "repository.write",
    "repository.delete",
    "package.read",
    "package.write",
    "artifact.read",
    "artifact.write",
    "policy.read",
    "policy.write",
    "token.read",
    "token.create",
    "token.rotate",
    "token.revoke",
];

/// Whether a permission is scoped to a repository pattern (TS
/// `grantNeedsRepository`): repository/package/artifact/policy actions except
/// the org-wide `repository.create`.
#[must_use]
pub fn grant_needs_repository(permission: &str) -> bool {
    permission != "repository.create"
        && (permission.starts_with("repository.")
            || permission.starts_with("package.")
            || permission.starts_with("artifact.")
            || permission.starts_with("policy."))
}

/// Human-readable `permission (scope, …)` label for one stored grant row (TS
/// `grantLabel`).
#[must_use]
pub fn grant_label(grant: &db::PermissionGrantRow) -> String {
    let scopes: Vec<&str> = [
        grant.repository_pattern.as_deref(),
        grant.package_pattern.as_deref(),
        grant.artifact_pattern.as_deref(),
        grant.policy.as_deref(),
        grant.token_target.as_deref(),
        grant.target_token_id.as_ref().map(|_| ""),
    ]
    .into_iter()
    .flatten()
    .collect();
    if scopes.is_empty() {
        grant.permission.clone()
    } else {
        format!("{} ({})", grant.permission, scopes.join(", "))
    }
}

/// Summarize grants as a single `"; "`-joined string (TS `grantsSummary`).
#[must_use]
pub fn grants_summary(grants: &[db::PermissionGrantRow]) -> String {
    if grants.is_empty() {
        return "no grants".to_owned();
    }
    grants.iter().map(grant_label).collect::<Vec<_>>().join("; ")
}

/// Filtered dropdown options: everything when the caller holds `system.admin`
/// (the implied-everything wildcard), otherwise only held options (TS
/// `grantOptions` memo).
#[must_use]
pub fn grant_options_for(caller_permissions: &[types::PermissionKey]) -> Vec<&'static str> {
    let is_admin = caller_permissions.iter().any(|p| p.as_str() == "system.admin");
    TOKEN_PERMISSION_OPTIONS
        .iter()
        .copied()
        .filter(|option| is_admin || caller_permissions.iter().any(|p| p.as_str() == *option))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::str::FromStr;

    fn keys(values: &[&str]) -> Vec<types::PermissionKey> {
        values.iter().map(|v| types::PermissionKey::from_str(v).unwrap()).collect()
    }

    #[test]
    fn fourteen_options_in_ts_order() {
        assert_eq!(TOKEN_PERMISSION_OPTIONS.len(), 14);
        assert_eq!(TOKEN_PERMISSION_OPTIONS[0], "org.read");
        assert_eq!(TOKEN_PERMISSION_OPTIONS[13], "token.revoke");
        // Every option is a real vocabulary key.
        for option in TOKEN_PERMISSION_OPTIONS {
            types::PermissionKey::from_str(option).unwrap_or_else(|e| panic!("{e}"));
        }
        // And none of them is system-scoped.
        assert!(!TOKEN_PERMISSION_OPTIONS.contains(&"system.admin"));
        assert!(!TOKEN_PERMISSION_OPTIONS.contains(&"user.read"));
    }

    #[test]
    fn needs_repository_matches_ts() {
        assert!(grant_needs_repository("repository.read"));
        assert!(grant_needs_repository("package.write"));
        assert!(grant_needs_repository("artifact.read"));
        assert!(grant_needs_repository("policy.write"));
        assert!(!grant_needs_repository("org.read"));
        assert!(!grant_needs_repository("token.create"));
        // Creation is authorized against the organization, not a repo pattern.
        assert!(!grant_needs_repository("repository.create"));
        assert!(!grant_needs_repository("user.read"));
    }

    #[test]
    fn admin_sees_all_others_filtered() {
        let admin = keys(&["system.admin"]);
        assert_eq!(grant_options_for(&admin).len(), 14);

        let limited = keys(&["org.read", "repository.read", "token.read", "user.read"]);
        let options = grant_options_for(&limited);
        assert_eq!(options, vec!["org.read", "repository.read", "token.read"]);
    }

    #[test]
    fn summaries_render_like_grants_summary() {
        let make_row = |perm: &str| db::PermissionGrantRow {
            id: uuid::Uuid::nil(),
            org_id: None,
            user_id: None,
            group_id: None,
            token_id: None,
            permission: perm.to_owned(),
            repository_id: None,
            repository_pattern: None,
            package_pattern: None,
            artifact_pattern: None,
            policy: None,
            token_target: None,
            target_token_id: None,
            granted_by_user_id: None,
            source: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        assert_eq!(grants_summary(&[]), "no grants");

        let mut scoped = make_row("package.write");
        scoped.repository_pattern = Some("team/*".to_owned());
        assert_eq!(grants_summary(std::slice::from_ref(&scoped)), "package.write (team/*)");

        let plain = [make_row("org.read"), make_row("token.read")];
        assert_eq!(grants_summary(&plain), "org.read; token.read");
    }
}
