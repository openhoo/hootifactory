//! Repository scan-policy pattern matching + resolution — port of
//! `ScanPolicyPattern`, `isValidRepositoryPattern`, `escapeRegExp`,
//! `repositoryPatternMatches`, `patternSpecificity`, `policyTime`, and
//! `resolveScanPolicy` from `packages/scan-core/src/index.ts` (lines 160–228).

use regex::Regex;

/// Shape any scan-policy row must expose for [`resolve_scan_policy`].
///
/// Mirrors the TS structural constraint
/// `{ repositoryPattern: string; id?; createdAt?; updatedAt? }`. Timestamps
/// are epoch milliseconds (`i64`); callers convert their date types (invalid /
/// absent timestamps behave like TS's `NaN → 0` fallback by returning `None`).
pub trait ScanPolicyPattern {
    /// The `repositoryPattern` column.
    fn repository_pattern(&self) -> &str;

    /// The row `id` used as the final tie-break (TS `id ?? ""`).
    fn policy_id(&self) -> Option<&str> {
        None
    }

    /// `updatedAt` as epoch milliseconds, if known.
    fn updated_at_epoch_ms(&self) -> Option<i64> {
        None
    }

    /// `createdAt` as epoch milliseconds, if known.
    fn created_at_epoch_ms(&self) -> Option<i64> {
        None
    }
}

/// Conservative validator ported line-for-line from TS
/// `isValidRepositoryPattern`:
/// 1. non-empty and ≤ 256 chars,
/// 2. must not contain `..`,
/// 3. bare `*` allowed,
/// 4. at least one ASCII alnum char,
/// 5. full match of `^[A-Za-z0-9*][A-Za-z0-9._*-]*$`.
///
// The charset checks are exactly equivalent to compiling the two TS regexes
// per candidate, without the per-call regex cost.
#[must_use]
pub fn is_valid_repository_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.chars().count() > 256 {
        return false;
    }
    if pattern.contains("..") {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    // `/[A-Za-z0-9]/.test(pattern)`
    if !pattern.chars().any(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // `/^[A-Za-z0-9*][A-Za-z0-9._*-]*$/`
    let mut chars = pattern.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '*');
    first_ok && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '*' | '-'))
}

/// Port of TS `escapeRegExp`: escapes `[.*+?^${}()|[\]\\]`. Copied EXACTLY —
/// the same metachar set must be escaped before joining wildcard segments so
/// emitted patterns stay equivalent between JS `RegExp` and `regex`.
fn escape_reg_exp(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(
            c,
            '.' | '*' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Port of `repositoryPatternMatches`:
/// invalid patterns never match; patterns without `*` compare exactly;
/// otherwise split on `*`, escape each segment, join with `.*`, anchor `^…$`
/// (case-sensitive full match).
#[must_use]
pub fn repository_pattern_matches(pattern: &str, repo_name: &str) -> bool {
    if !is_valid_repository_pattern(pattern) {
        return false;
    }
    if !pattern.contains('*') {
        return pattern == repo_name;
    }
    // TS: new RegExp(`^${source}$`).test(repoName)
    let source = pattern.split('*').map(escape_reg_exp).collect::<Vec<_>>().join(".*");
    // Post-validation the source only contains escaped literals + ".*", so
    // construction cannot fail; a failure falls back to no-match instead of
    // panicking (mirrors TS where an exception would propagate nothing here).
    Regex::new(&format!("^{source}$")).map(|re| re.is_match(repo_name)).unwrap_or(false)
}

/// Port of `patternSpecificity`: exactness flag, literal char count, and
/// wildcard count of a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PatternSpecificity {
    exact: u8,
    literal_chars: usize,
    wildcard_chars: usize,
}

fn pattern_specificity(pattern: &str) -> PatternSpecificity {
    let wildcard_chars = pattern.matches('*').count();
    PatternSpecificity {
        exact: if wildcard_chars == 0 { 1 } else { 0 },
        literal_chars: pattern.chars().count() - wildcard_chars,
        wildcard_chars,
    }
}

/// Port of `policyTime`: `updatedAt ?? createdAt ?? 0`. TS maps non-finite
/// dates to 0; epoch-millisecond integers are always finite, so `None`
/// (absent) plays that role.
fn policy_time(policy: &impl ScanPolicyPattern) -> i64 {
    policy.updated_at_epoch_ms().or(policy.created_at_epoch_ms()).unwrap_or(0)
}

fn policy_id_str(policy: &impl ScanPolicyPattern) -> &str {
    policy.policy_id().unwrap_or("")
}

/// Resolve the winning scan policy for `repo_name`.
///
/// Port of `resolveScanPolicy<T extends ScanPolicyPattern>`: filter to matching
/// repository patterns, then sort by specificity and pick the first:
/// 1. exact (non-wildcard) patterns first,
/// 2. more literal characters first,
/// 3. fewer wildcard characters first,
/// 4. newest (`updatedAt ?? createdAt`) first,
/// 5. lexicographically larger `id ?? ""` first (TS `localeCompare`; ids are
///    opaque ASCII in this system, so byte order matches).
///
/// Both sorts are stable (V8 `Array.prototype.sort` / Rust `sort_by`), so ties
/// beyond step 5 keep the original array order.
#[must_use]
pub fn resolve_scan_policy<'a, P: ScanPolicyPattern>(
    policies: &'a [P],
    repo_name: &str,
) -> Option<&'a P> {
    let mut matches: Vec<&P> = policies
        .iter()
        .filter(|policy| repository_pattern_matches(policy.repository_pattern(), repo_name))
        .collect();
    matches.sort_by(|ra, rb| {
        let (a, b): (&P, &P) = (*ra, *rb);
        let a_spec = pattern_specificity(a.repository_pattern());
        let b_spec = pattern_specificity(b.repository_pattern());
        b_spec
            .exact
            .cmp(&a_spec.exact)
            .then_with(|| b_spec.literal_chars.cmp(&a_spec.literal_chars))
            .then_with(|| a_spec.wildcard_chars.cmp(&b_spec.wildcard_chars))
            .then_with(|| policy_time(b).cmp(&policy_time(a)))
            .then_with(|| policy_id_str(b).cmp(policy_id_str(a)))
    });
    matches.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Row {
        id: &'static str,
        repository_pattern: &'static str,
        updated_at_ms: Option<i64>,
        created_at_ms: i64,
    }

    impl ScanPolicyPattern for Row {
        fn repository_pattern(&self) -> &str {
            self.repository_pattern
        }
        fn policy_id(&self) -> Option<&str> {
            Some(self.id)
        }
        fn updated_at_epoch_ms(&self) -> Option<i64> {
            self.updated_at_ms
        }
        fn created_at_epoch_ms(&self) -> Option<i64> {
            Some(self.created_at_ms)
        }
    }

    // Epoch ms of 2025-01-01T00:00:00Z .. 2025-01-04T00:00:00Z (UTC days),
    // mirroring the Date values in index.test.ts.
    const JAN_1_MS: i64 = 1_735_689_600_000;
    const JAN_2_MS: i64 = 1_735_776_000_000;
    const JAN_3_MS: i64 = 1_735_862_400_000;
    const JAN_4_MS: i64 = 1_735_948_800_000;

    #[test]
    fn validates_repository_policy_patterns_conservatively() {
        // Assertions ported 1:1 from index.test.ts.
        assert!(is_valid_repository_pattern("*"));
        assert!(is_valid_repository_pattern("scan-*"));
        assert!(is_valid_repository_pattern("scan.prod_1"));
        assert!(!is_valid_repository_pattern(""));
        assert!(!is_valid_repository_pattern("**"), "no alnum char");
        assert!(!is_valid_repository_pattern("../repo"), "contains '..'");
        assert!(!is_valid_repository_pattern("repo/name"), "'/' outside charset");
    }

    #[test]
    fn matches_scan_policy_repository_globs_against_repository_names() {
        // Assertions ported 1:1 from index.test.ts.
        assert!(repository_pattern_matches("*", "scan-prod"));
        assert!(repository_pattern_matches("scan-*", "scan-prod"));
        assert!(!repository_pattern_matches("scan-*", "prod-scan"));
        assert!(repository_pattern_matches("scan-prod", "scan-prod"));
        assert!(!repository_pattern_matches("scan-prod", "scan-prod-canary"));
    }

    #[test]
    fn glob_edges_escape_regex_metachars_and_anchor_fully() {
        // Literal '.' must not act as a wildcard; '*' may span dots/underscores.
        assert!(repository_pattern_matches("scan.prod", "scan.prod"));
        assert!(!repository_pattern_matches("scan.prod", "scanXprod"));
        assert!(repository_pattern_matches("a*b", "a.any-really.long.b"));
        assert!(!repository_pattern_matches("a*b", "bacab")); // anchored ^…$
        assert!(!repository_pattern_matches("scan-*", "SCAN-prod"), "case-sensitive");
    }

    #[test]
    fn resolves_scan_policies_by_specificity_and_deterministic_newest_tie_break() {
        // Rows ported from index.test.ts (same order, same timestamps/modes).
        let rows = [
            Row {
                id: "wild",
                repository_pattern: "*",
                updated_at_ms: None,
                created_at_ms: JAN_1_MS,
            },
            Row {
                id: "glob",
                repository_pattern: "scan-*",
                updated_at_ms: None,
                created_at_ms: JAN_2_MS,
            },
            Row {
                id: "exact-old",
                repository_pattern: "scan-prod",
                updated_at_ms: None,
                created_at_ms: JAN_3_MS,
            },
            Row {
                id: "exact-new",
                repository_pattern: "scan-prod",
                updated_at_ms: None,
                created_at_ms: JAN_4_MS,
            },
        ];

        // Ported assertions.
        assert_eq!(resolve_scan_policy(&rows, "scan-canary").map(|r| r.id), Some("glob"));
        assert_eq!(resolve_scan_policy(&rows, "other").map(|r| r.id), Some("wild"));
        assert_eq!(resolve_scan_policy(&rows, "scan-prod").map(|r| r.id), Some("exact-new"));
    }

    #[test]
    fn tie_break_prefers_more_literals_then_newer_then_larger_id() {
        let rows = [
            // Equal literal count (3) + wildcard count (1): newer updatedAt wins.
            Row {
                id: "older",
                repository_pattern: "sc*n",
                updated_at_ms: Some(JAN_1_MS),
                created_at_ms: 0,
            },
            Row {
                id: "newer",
                repository_pattern: "s*an",
                updated_at_ms: Some(JAN_2_MS),
                created_at_ms: 0,
            },
            // Identical time + pattern: lexicographically LARGER id wins
            // (TS String(b.id).localeCompare(String(a.id)) descending).
            Row {
                id: "aaa",
                repository_pattern: "*",
                updated_at_ms: None,
                created_at_ms: JAN_3_MS,
            },
            Row {
                id: "zzz",
                repository_pattern: "*",
                updated_at_ms: None,
                created_at_ms: JAN_3_MS,
            },
        ];

        assert_eq!(resolve_scan_policy(&rows, "scan").map(|r| r.id), Some("newer"));
        assert_eq!(resolve_scan_policy(&rows, "other").map(|r| r.id), Some("zzz"));
    }

    #[test]
    fn exact_beats_longer_glob_and_missing_ids_tie_break_as_empty() {
        // Exact short pattern wins over glob with far more literal chars.
        let rows = [
            Row {
                id: "",
                repository_pattern: "very-long-prefix-name",
                updated_at_ms: None,
                created_at_ms: JAN_1_MS,
            },
            Row {
                id: "",
                repository_pattern: "short*",
                updated_at_ms: None,
                created_at_ms: JAN_2_MS,
            },
        ];
        assert_eq!(
            resolve_scan_policy(&rows, "very-long-prefix-name").map(|r| r.repository_pattern()),
            Some("very-long-prefix-name")
        );
        // Both rows have empty ids: stable sort keeps input order (wildcardChars
        // equal, times differ → newer wins here).
        assert_eq!(
            resolve_scan_policy(&rows, "short-lived").map(|r| r.repository_pattern()),
            Some("short*")
        );
    }

    #[test]
    fn no_match_returns_none() {
        let rows = [Row {
            id: "glob",
            repository_pattern: "scan-*",
            updated_at_ms: None,
            created_at_ms: JAN_1_MS,
        }];
        assert!(resolve_scan_policy(&rows, "other").is_none());
        assert!(resolve_scan_policy::<Row>(&[], "anything").is_none());
    }
}
