//! IdP-group → local org/group mapping. Port of
//! `packages/auth/src/oidc-claims.ts`: contributions are deduplicated per
//! (org, group) with the contributing IdP groups accumulated in `groups`.

use super::types::{OidcGroupGrant, OidcGroupMappings};

/// Map IdP group names to local org/group grants (`mapGroupsToOrgGroups`).
pub fn map_groups_to_org_groups(
    groups: &[String],
    group_mappings: &OidcGroupMappings,
) -> Vec<OidcGroupGrant> {
    let mut by_org_group: Vec<(String, String, Vec<String>)> = Vec::new();
    for idp_group in groups {
        let Some(grants) = group_mappings.get(idp_group) else { continue };
        for grant in grants {
            if let Some(existing) = by_org_group
                .iter_mut()
                .find(|(org, group, _)| *org == grant.org && *group == grant.group)
            {
                // Merge into the existing entry, never double-listing a group.
                if !existing.2.iter().any(|g| g == idp_group) {
                    existing.2.push(idp_group.clone());
                }
            } else {
                by_org_group.push((
                    grant.org.clone(),
                    grant.group.clone(),
                    vec![idp_group.clone()],
                ));
            }
        }
    }
    by_org_group
        .into_iter()
        .map(|(org, group, groups)| OidcGroupGrant { org, group, groups })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn mappings(entries: &[(&str, &[(&str, &str)])]) -> OidcGroupMappings {
        let mut map: BTreeMap<String, Vec<super::super::types::OidcGroupMappingTarget>> =
            BTreeMap::new();
        for (idp_group, targets) in entries {
            map.insert(
                (*idp_group).to_owned(),
                targets
                    .iter()
                    .map(|(org, group)| super::super::types::OidcGroupMappingTarget {
                        org: (*org).to_owned(),
                        group: (*group).to_owned(),
                    })
                    .collect(),
            );
        }
        map
    }

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn merges_contributing_idp_groups_for_the_same_local_group() {
        // Port of packages/auth/src/oidc-claims.test.ts.
        let grants = map_groups_to_org_groups(
            &names(&["team-a", "team-b"]),
            &mappings(&[
                ("team-a", &[("acme", "developers")]),
                ("team-b", &[("acme", "developers")]),
            ]),
        );
        assert_eq!(
            grants,
            vec![OidcGroupGrant {
                org: "acme".to_owned(),
                group: "developers".to_owned(),
                groups: names(&["team-a", "team-b"]),
            }]
        );
    }

    #[test]
    fn ignores_duplicate_group_names_without_double_listing() {
        let grants = map_groups_to_org_groups(
            &names(&["team-a", "team-a"]),
            &mappings(&[("team-a", &[("acme", "developers")])]),
        );
        assert_eq!(grands_len(&grants), 1);
        assert_eq!(grants[0].groups, names(&["team-a"]));
    }

    fn grands_len(grants: &[OidcGroupGrant]) -> usize {
        grants.len()
    }

    #[test]
    fn keeps_distinct_target_groups_for_the_same_organization() {
        let grants = map_groups_to_org_groups(
            &names(&["viewers", "admins"]),
            &mappings(&[("viewers", &[("acme", "viewers")]), ("admins", &[("acme", "admins")])]),
        );
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].group, "viewers");
        assert_eq!(grants[1].group, "admins");
    }

    #[test]
    fn multi_org_mappings_keep_each_distinct_local_group() {
        // Port of packages/auth/src/oidc.test.ts (multi-org block).
        let grants = map_groups_to_org_groups(
            &names(&["everyone", "developers", "platform-admins"]),
            &mappings(&[
                ("everyone", &[("acme", "viewers")]),
                ("developers", &[("acme", "developers"), ("tools", "developers")]),
                ("platform-admins", &[("acme", "admins")]),
            ]),
        );
        assert_eq!(grants.len(), 4);
        assert_eq!(
            grants[0],
            OidcGroupGrant {
                org: "acme".into(),
                group: "viewers".into(),
                groups: names(&["everyone"])
            }
        );
        assert_eq!(
            grants[1],
            OidcGroupGrant {
                org: "acme".into(),
                group: "developers".into(),
                groups: names(&["developers"])
            }
        );
        assert_eq!(
            grants[2],
            OidcGroupGrant {
                org: "tools".into(),
                group: "developers".into(),
                groups: names(&["developers"])
            }
        );
        assert_eq!(
            grants[3],
            OidcGroupGrant {
                org: "acme".into(),
                group: "admins".into(),
                groups: names(&["platform-admins"])
            }
        );
    }

    #[test]
    fn unmapped_groups_contribute_nothing() {
        let grants = map_groups_to_org_groups(
            &names(&["unmapped"]),
            &mappings(&[("mapped", &[("acme", "viewers")])]),
        );
        assert!(grants.is_empty());
    }
}
