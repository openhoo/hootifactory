//! Repository scope pattern matching. Port of `packages/auth/src/scope.ts`.
//!
//! - `"*"`         matches everything (org-wide)
//! - `"acme/*"`    matches `"acme"` and anything under `"acme/"`
//! - `"acme*"`     prefix glob
//! - `"acme/app"`  exact

/// The repository identity a token scope may target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenScopeRepository {
    pub name: String,
    pub mount_path: String,
}

/// `patternMatches(pattern, name)`.
pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return name == prefix || name.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    pattern == name
}

/// A token scope may also target a repo by its mount-relative path (the mount
/// path with its leading mount segment removed) — derived generically from the
/// mount path so no module identity leaks here. Port of `scopeMayTargetRepo`.
pub fn scope_may_target_repo(pattern: &str, repo: &TokenScopeRepository) -> bool {
    if pattern_matches(pattern, &repo.name) {
        return true;
    }
    let slash = repo.mount_path.find('/');
    let mount_relative = slash.map(|idx| &repo.mount_path[idx + 1..]);
    let Some(mount_relative) = mount_relative else { return false };
    if pattern_matches(pattern, mount_relative)
        || pattern.starts_with(&format!("{mount_relative}/"))
    {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return prefix.starts_with(&format!("{mount_relative}/"))
            || mount_relative.starts_with(prefix);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_prefix_slash_prefix_and_org_wide_patterns() {
        // Port of packages/auth/src/scope.test.ts.
        assert!(pattern_matches("*", "any/repo"));
        assert!(pattern_matches("team/*", "team"));
        assert!(pattern_matches("team/*", "team/api"));
        assert!(pattern_matches("team*", "team-api"));
        assert!(pattern_matches("team/api", "team/api"));
        assert!(!pattern_matches("team/api", "team/api2"));
        assert!(!pattern_matches("acme/*", "other/app"));
    }

    #[test]
    fn matches_patterns_against_mount_relative_paths() {
        let named = TokenScopeRepository {
            name: "packages".to_owned(),
            mount_path: "mod/acme/packages".to_owned(),
        };
        assert!(scope_may_target_repo("packages", &named));
        assert!(scope_may_target_repo("pack*", &named));
        assert!(!scope_may_target_repo("other*", &named));

        // A module whose clients address it by mount-relative path: the first
        // mount segment is stripped and the remainder is matched.
        let path_addressed = TokenScopeRepository {
            name: "containers".to_owned(),
            mount_path: "mod/acme/containers".to_owned(),
        };
        assert!(scope_may_target_repo("acme/containers", &path_addressed));
        assert!(scope_may_target_repo("acme/containers/app", &path_addressed));
        assert!(scope_may_target_repo("acme/*", &path_addressed));
        assert!(!scope_may_target_repo("other/*", &path_addressed));
    }
}
