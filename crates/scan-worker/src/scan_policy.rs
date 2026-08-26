//! Scan-policy evaluation + finding dedupe — port of
//! `apps/scan-worker/src/scan-policy.ts`, plus `loadPolicy`
//! (`packages/registry-platform/src/governance/scan-policy.ts` →
//! [`scan_core::resolve_scan_policy`] over the `scan_policies` table).

use db::{Db, ScanPolicyRow};
use scan_core::{
    ArtifactState, FindingType, NormalizedFinding, PolicyMode, Severity, max_severity,
    resolve_scan_policy, severity_order,
};

/// The rule subset of a `scan_policies` row the evaluator reads
/// (`ScanPolicyRules`; nullable fields mirror TS `null`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanPolicyRules {
    pub mode: Option<PolicyMode>,
    pub block_on_severity: Option<Severity>,
    pub block_on_malware: Option<String>,
    pub deny_licenses: Option<Vec<String>>,
    pub max_cvss: Option<f64>,
}

impl ScanPolicyRules {
    /// Adapt a persisted policy row (`loadPolicy` return shape).
    #[must_use]
    pub fn from_row(row: &ScanPolicyRow) -> Self {
        Self {
            mode: Some(policy_mode_of(row.mode)),
            block_on_severity: row.block_on_severity.map(severity_of),
            block_on_malware: Some(row.block_on_malware.clone()),
            deny_licenses: row.deny_licenses.clone(),
            max_cvss: row.max_cvss,
        }
    }
}

/// One policy evaluation (`ScanPolicyEvaluation`). `reasons` mirrors the TS
/// reasons struct byte-for-byte; it lands inside `artifacts.policy_decision`.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanPolicyEvaluation {
    pub highest: Severity,
    pub max_cvss: f64,
    pub mode: PolicyMode,
    pub threshold: Severity,
    pub reasons: PolicyReasons,
    pub state: ArtifactState,
}

/// Per-gate violation flags (`reasons`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReasons {
    pub severity_violates: bool,
    pub malware_violates: bool,
    pub cvss_violates: bool,
    pub license_violates: bool,
}

/// Resolve the winning policy for `(org_id, repo_name)` — port of
/// `resolveRegistryScanPolicy`: all org policies through the shared
/// specificity resolver in [`scan_core::resolve_scan_policy`].
///
/// # Errors
/// Propagates the policy-row query failure.
pub async fn load_policy(
    db: &Db,
    org_id: uuid::Uuid,
    repo_name: &str,
) -> Result<Option<ScanPolicyRow>, sqlx::Error> {
    let rows: Vec<ScanPolicyRow> = sqlx::query_as(
        "SELECT * FROM scan_policies WHERE org_id = $1 ORDER BY created_at ASC, id ASC",
    )
    .bind(org_id)
    .fetch_all(db.pool())
    .await?;
    let patterns: Vec<ScanPolicyPatternRow> =
        rows.iter().map(|row| ScanPolicyPatternRow { row, id_str: row.id.to_string() }).collect();
    Ok(resolve_scan_policy(&patterns, repo_name).map(|win| win.row.clone()))
}

/// Adapter binding the db row to [`scan_core::ScanPolicyPattern`] (the db crate
/// stays observability/domain-free, so the trait impl lives here like TS's
/// structural constraint).
struct ScanPolicyPatternRow<'a> {
    row: &'a ScanPolicyRow,
    id_str: String,
}

impl scan_core::ScanPolicyPattern for ScanPolicyPatternRow<'_> {
    fn repository_pattern(&self) -> &str {
        &self.row.repository_pattern
    }
    fn policy_id(&self) -> Option<&str> {
        Some(&self.id_str)
    }
    fn updated_at_epoch_ms(&self) -> Option<i64> {
        Some(self.row.updated_at.timestamp_millis())
    }
    fn created_at_epoch_ms(&self) -> Option<i64> {
        Some(self.row.created_at.timestamp_millis())
    }
}

fn policy_mode_of(mode: db::PolicyMode) -> PolicyMode {
    match mode.as_str() {
        "enforce" => PolicyMode::Enforce,
        _ => PolicyMode::Audit,
    }
}

fn severity_of(severity: db::Severity) -> Severity {
    scan_core::normalize_severity(severity.as_str())
}

fn dedupe_key(finding: &NormalizedFinding) -> String {
    format!(
        "{}:{}:{}",
        finding.r#type.as_str(),
        finding.vuln_id.as_deref().or(finding.title.as_deref()).unwrap_or(""),
        finding.purl.as_deref().or(finding.package_name.as_deref()).unwrap_or(""),
    )
}

/// Conservative cross-scanner merge keyed by
/// type : vuln-or-title : purl-or-package (`dedupeFindings`).
///
/// Grype and Trivy can report the same CVE/PURL, and fan-out appends results in
/// completion order — keeping whichever duplicate arrived first would make the
/// policy outcome nondeterministic and could discard a critical behind a high.
/// Merge conservatively instead: the worse severity wins, and the higher CVSS
/// score survives even when it came from the lower-severity copy (dropping a
/// 9.8 behind a kept 7.5 would silently loosen a maxCvss gate). Fully equal
/// duplicates keep the first. First-occurrence order is preserved (TS `Map`
/// iteration parity).
#[must_use]
pub fn dedupe_findings(items: Vec<NormalizedFinding>) -> Vec<NormalizedFinding> {
    let mut kept: Vec<(String, NormalizedFinding)> = Vec::new();
    for finding in items {
        let key = dedupe_key(&finding);
        match kept.iter_mut().find(|(k, _)| *k == key) {
            Some((_, existing)) => {
                *existing = merge_duplicate_finding(existing, &finding);
            }
            None => kept.push((key, finding)),
        }
    }
    kept.into_iter().map(|(_, finding)| finding).collect()
}

fn merge_duplicate_finding(a: &NormalizedFinding, b: &NormalizedFinding) -> NormalizedFinding {
    let worst = if severity_order(a.severity) >= severity_order(b.severity) { a } else { b };
    // TS maps an absent score to -1 before taking Math.max.
    let cvss_a = a.cvss_score;
    let cvss_b = b.cvss_score;
    let max_cvss = match (cvss_a, cvss_b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    };
    if max_cvss.is_none() || worst.cvss_score == max_cvss {
        return worst.clone();
    }
    NormalizedFinding { cvss_score: max_cvss, ..worst.clone() }
}

/// Evaluate findings against repository rules (`evaluateScanPolicy`).
///
/// Defaults mirror TS: threshold `low`, malware gate on unless explicitly
/// `"false"`, no CVSS cap, empty deny list, mode `audit`. A violation under
/// `audit` quarantines; under `enforce` it blocks. Clean otherwise.
#[must_use]
pub fn evaluate_scan_policy(
    findings: &[NormalizedFinding],
    policy: Option<&ScanPolicyRules>,
) -> ScanPolicyEvaluation {
    let (highest, max_cvss) = summarize_findings(findings);
    let threshold = policy.and_then(|p| p.block_on_severity).unwrap_or(Severity::Low);
    let deny_licenses = policy.and_then(|p| p.deny_licenses.clone()).unwrap_or_default();
    let reasons = PolicyReasons {
        severity_violates: !findings.is_empty()
            && severity_order(highest) >= severity_order(threshold),
        malware_violates: policy.and_then(|p| p.block_on_malware.as_deref()).unwrap_or("true")
            != "false"
            && findings.iter().any(|f| f.r#type == FindingType::Malware),
        cvss_violates: policy.and_then(|p| p.max_cvss).is_some_and(|cap| max_cvss > cap),
        license_violates: !deny_licenses.is_empty()
            && findings.iter().any(|f| {
                f.r#type == FindingType::License
                    && f.title.as_deref().is_some_and(|t| deny_licenses.iter().any(|d| d == t))
            }),
    };
    let violates = reasons.severity_violates
        || reasons.malware_violates
        || reasons.cvss_violates
        || reasons.license_violates;
    let mode = policy.and_then(|p| p.mode).unwrap_or(PolicyMode::Audit);
    ScanPolicyEvaluation {
        highest,
        max_cvss,
        mode,
        threshold,
        state: if violates {
            match mode {
                PolicyMode::Enforce => ArtifactState::Blocked,
                PolicyMode::Audit => ArtifactState::Quarantined,
            }
        } else {
            ArtifactState::Clean
        },
        reasons,
    }
}

fn summarize_findings(findings: &[NormalizedFinding]) -> (Severity, f64) {
    let mut highest = Severity::Unknown;
    let mut max_cvss = 0.0_f64;
    for finding in findings {
        highest = max_severity(highest, finding.severity);
        if let Some(score) = finding.cvss_score {
            max_cvss = max_cvss.max(score);
        }
    }
    (highest, max_cvss)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn template() -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: None,
            aliases: None,
            purl: None,
            package_name: None,
            package_version: None,
            severity: Severity::Unknown,
            cvss_score: None,
            fixed_version: None,
            title: None,
            description: None,
            data: None,
        }
    }

    fn vuln(
        vuln_id: &str,
        purl: &str,
        package: &str,
        severity: Severity,
        cvss: Option<f64>,
    ) -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: Some(vuln_id.to_owned()),
            purl: Some(purl.to_owned()),
            package_name: Some(package.to_owned()),
            severity,
            cvss_score: cvss,
            ..template()
        }
    }

    // Parity: scan-policy.test.ts "deduplicates findings by type, vulnerability/title,
    // and package identity".
    #[test]
    fn dedupes_by_type_id_and_package_identity() {
        let findings = dedupe_findings(vec![
            vuln("CVE-1", "pkg:npm/a@1.0.0", "a", Severity::High, None),
            vuln("CVE-1", "pkg:npm/a@1.0.0", "a", Severity::Critical, None),
            NormalizedFinding {
                r#type: FindingType::Malware,
                title: Some("EICAR".to_owned()),
                package_name: Some("payload".to_owned()),
                severity: Severity::Critical,
                ..template()
            },
        ]);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].r#type, FindingType::Malware);
    }

    #[test]
    fn keeps_first_occurrence_order_for_distinct_findings() {
        let findings = dedupe_findings(vec![
            vuln("CVE-2", "pkg:npm/b@1", "b", Severity::Low, None),
            NormalizedFinding {
                r#type: FindingType::License,
                title: Some("GPL-3.0".to_owned()),
                severity: Severity::Negligible,
                ..template()
            },
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Medium, None),
        ]);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].package_name.as_deref(), Some("b"));
        assert_eq!(findings[2].package_name.as_deref(), Some("a"));
    }

    #[test]
    fn merges_conservatively_worse_severity_wins_and_higher_cvss_survives() {
        let merged = dedupe_findings(vec![
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::High, Some(7.5)),
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, Some(9.8)),
        ]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].severity, Severity::Critical);
        assert_eq!(merged[0].cvss_score, Some(9.8));
    }

    #[test]
    fn higher_cvss_from_lower_severity_copy_is_carried_over() {
        let merged = dedupe_findings(vec![
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, Some(7.5)),
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::High, Some(9.8)),
        ]);
        assert_eq!(merged[0].severity, Severity::Critical);
        assert_eq!(merged[0].cvss_score, Some(9.8));
    }

    #[test]
    fn fully_equal_duplicates_keep_the_first() {
        let first = vuln("CVE-1", "pkg:npm/a@1", "a", Severity::High, Some(7.5));
        let second = first.clone();
        let merged = dedupe_findings(vec![first, second]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].cvss_score, Some(7.5));
    }

    #[test]
    fn absent_cvss_never_invents_a_score_but_adopts_a_present_one() {
        let none_then_some = dedupe_findings(vec![
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, None),
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, Some(9.1)),
        ]);
        assert_eq!(none_then_some[0].cvss_score, Some(9.1));

        let some_then_none = dedupe_findings(vec![
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, Some(9.1)),
            vuln("CVE-1", "pkg:npm/a@1", "a", Severity::Critical, None),
        ]);
        assert_eq!(some_then_none[0].cvss_score, Some(9.1));
    }

    // Parity: scan-policy.test.ts "quarantines audit-mode policy violations and blocks
    // enforce-mode violations".
    #[test]
    fn audit_quarantines_and_enforce_blocks() {
        let findings = [vuln("CVE-1", "pkg:npm/openssl@1", "openssl", Severity::High, Some(8.5))];
        let rules = ScanPolicyRules {
            block_on_severity: Some(Severity::Medium),
            mode: Some(PolicyMode::Audit),
            ..ScanPolicyRules::default()
        };
        let evaluation = evaluate_scan_policy(&findings, Some(&rules));
        assert_eq!(evaluation.highest, Severity::High);
        assert_eq!(evaluation.max_cvss, 8.5);
        assert_eq!(evaluation.state, ArtifactState::Quarantined);
        assert!(evaluation.reasons.severity_violates);

        let rules = ScanPolicyRules { mode: Some(PolicyMode::Enforce), ..rules };
        assert_eq!(evaluate_scan_policy(&findings, Some(&rules)).state, ArtifactState::Blocked);
    }

    // Parity: scan-policy.test.ts "applies malware, CVSS, and license gates".
    #[test]
    fn malware_cvss_and_license_gates_apply_together() {
        let findings = [
            NormalizedFinding {
                r#type: FindingType::Malware,
                title: Some("EICAR".to_owned()),
                severity: Severity::Unknown,
                ..template()
            },
            NormalizedFinding {
                r#type: FindingType::License,
                title: Some("GPL-3.0".to_owned()),
                severity: Severity::Negligible,
                ..template()
            },
            vuln("CVE-1", "pkg:npm/x@1", "x", Severity::Low, Some(9.1)),
        ];
        let rules = ScanPolicyRules {
            block_on_severity: Some(Severity::Critical),
            block_on_malware: Some("true".to_owned()),
            deny_licenses: Some(vec!["GPL-3.0".to_owned()]),
            max_cvss: Some(9.0),
            ..ScanPolicyRules::default()
        };
        let evaluation = evaluate_scan_policy(&findings, Some(&rules));
        assert_eq!(evaluation.state, ArtifactState::Quarantined);
        assert!(evaluation.reasons.malware_violates);
        assert!(evaluation.reasons.cvss_violates);
        assert!(evaluation.reasons.license_violates);
    }

    #[test]
    fn clean_when_no_gate_fires() {
        let evaluation = evaluate_scan_policy(&[], None);
        assert_eq!(evaluation.state, ArtifactState::Clean);
        assert_eq!(evaluation.highest, Severity::Unknown);
        assert_eq!(evaluation.threshold, Severity::Low);
        assert_eq!(evaluation.mode, PolicyMode::Audit);
        assert!(!evaluation.reasons.severity_violates);
    }

    #[test]
    fn block_on_malware_false_opts_out_of_the_malware_gate() {
        let findings = [NormalizedFinding {
            r#type: FindingType::Malware,
            title: Some("EICAR".to_owned()),
            severity: Severity::Unknown,
            ..template()
        }];
        let rules = ScanPolicyRules {
            block_on_malware: Some("false".to_owned()),
            ..ScanPolicyRules::default()
        };
        let evaluation = evaluate_scan_policy(&findings, Some(&rules));
        assert_eq!(evaluation.state, ArtifactState::Clean);
        assert!(!evaluation.reasons.malware_violates);
    }

    #[test]
    fn license_gate_requires_exact_denied_title_match() {
        let findings = [NormalizedFinding {
            r#type: FindingType::License,
            title: Some("MIT".to_owned()),
            severity: Severity::Negligible,
            ..template()
        }];
        let rules = ScanPolicyRules {
            deny_licenses: Some(vec!["GPL-3.0".to_owned(), "AGPL-3.0".to_owned()]),
            ..ScanPolicyRules::default()
        };
        assert_eq!(evaluate_scan_policy(&findings, Some(&rules)).state, ArtifactState::Clean);
    }

    #[test]
    fn empty_findings_never_trip_the_severity_gate_even_at_low_threshold() {
        let rules = ScanPolicyRules {
            block_on_severity: Some(Severity::Low),
            ..ScanPolicyRules::default()
        };
        let evaluation = evaluate_scan_policy(&[], Some(&rules));
        assert!(!evaluation.reasons.severity_violates);
        assert_eq!(evaluation.state, ArtifactState::Clean);
    }
}
