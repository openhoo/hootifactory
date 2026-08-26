//! Pure gating-coverage helpers — port of `apps/scan-worker/src/scan-gating.ts`.
//!
//! Kept in a leaf module with no `db` / `storage` imports so unit tests can
//! exercise them without any infrastructure seam (TS parity note preserved).

use std::collections::{HashMap, HashSet};

use scan_core::FindingType;
use scanner::{ResolvedScanner, ScannerFailure};

/// Finding types whose coverage gates whether an artifact may be served
/// (`GATING_FINDING_TYPES`). If a scanner that is the sole source of one of
/// these types fails, we must NOT return a clean-looking partial result — the
/// gate (e.g. enforce-mode malware blocking in [`crate::scan_policy`]) would
/// silently flip to fail-open.
pub fn gating_finding_types() -> HashSet<FindingType> {
    HashSet::from([FindingType::Malware, FindingType::Vuln])
}

/// A gating finding type is "uncovered" when a FAILED content scanner declares
/// it but no scanner that SUCCEEDED declares it — i.e. the failure dropped the
/// only coverage for a type the block policy gates on. Returns the uncovered
/// types so the caller can fail closed. ClamAV (sole `malware` source)
/// erroring while Grype/Trivy (`vuln`) succeed is the motivating case.
///
/// Deterministic output: uncovered types are ordered by the canonical
/// [`scan_core::FINDING_TYPES`] order.
pub fn uncovered_gating_finding_types(
    content_scanners: &[ResolvedScanner],
    errors: &[ScannerFailure],
) -> Vec<FindingType> {
    let gating = gating_finding_types();
    uncovered_gating_finding_types_with(content_scanners, errors, &gating)
}

/// Test/diagnostic variant with an explicit gating set.
pub fn uncovered_gating_finding_types_with(
    content_scanners: &[ResolvedScanner],
    errors: &[ScannerFailure],
    gating_types: &HashSet<FindingType>,
) -> Vec<FindingType> {
    if errors.is_empty() {
        return Vec::new();
    }
    let mut declared_by: HashMap<&str, Vec<FindingType>> = HashMap::new();
    for scanner in content_scanners {
        declared_by
            .insert(scanner.plugin.id(), scanner.plugin.capabilities().finding_types.to_vec());
    }
    let failed_ids: HashSet<&str> = errors.iter().map(|e| e.scanner.as_str()).collect();
    let mut covered_by_succeeded: HashSet<FindingType> = HashSet::new();
    for scanner in content_scanners {
        if failed_ids.contains(scanner.plugin.id()) {
            continue;
        }
        covered_by_succeeded.extend(scanner.plugin.capabilities().finding_types);
    }
    let mut uncovered: HashSet<FindingType> = HashSet::new();
    for id in &failed_ids {
        for finding_type in declared_by.get(id).into_iter().flatten() {
            if gating_types.contains(finding_type) && !covered_by_succeeded.contains(finding_type) {
                uncovered.insert(*finding_type);
            }
        }
    }
    scan_core::FINDING_TYPES.into_iter().filter(|t| uncovered.contains(t)).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::any::Any;
    use std::sync::Arc;

    struct FakeScanner {
        id: &'static str,
        input_kind_content: bool,
        finding_types: &'static [FindingType],
        available: bool,
    }

    impl FakeScanner {
        fn resolved(self) -> ResolvedScanner {
            let available = self.available;
            ResolvedScanner {
                plugin: Arc::new(FakePlugin(std::sync::Arc::new(self))),
                config: None,
                available,
                startup_error: None,
            }
        }
    }

    struct FakePlugin(std::sync::Arc<FakeScanner>);

    impl scanner::ScannerPlugin for FakePlugin {
        fn id(&self) -> &'static str {
            self.0.id
        }
        fn display_name(&self) -> &'static str {
            self.0.id
        }
        fn capabilities(&self) -> scanner::ScannerCapabilities {
            scanner::ScannerCapabilities {
                input_kind: if self.0.input_kind_content {
                    scanner::InputKind::Content
                } else {
                    scanner::InputKind::Dependencies
                },
                finding_types: self.0.finding_types,
                network: false,
            }
        }
        fn version(&self) -> &'static str {
            "1"
        }
        fn config_from_env(
            &self,
            _env: &config::Env,
        ) -> Result<Option<Arc<dyn Any + Send + Sync>>, scanner::ScanError> {
            Ok(None)
        }
        fn available(&self, _cfg: &dyn Any, _opts: &scanner::RuntimeOptions) -> bool {
            self.0.available
        }
    }

    fn failure(id: &str) -> ScannerFailure {
        ScannerFailure { scanner: id.to_owned(), error: "boom".into() }
    }

    // Parity: TS scan-gating coverage matrix exercised through scan-bytes tests —
    // ported here as direct unit coverage of the pure helper.
    #[test]
    fn no_errors_means_no_uncovered_types() {
        let scanners = [FakeScanner {
            id: "grype",
            input_kind_content: true,
            finding_types: &[FindingType::Vuln],
            available: true,
        }
        .resolved()];
        assert!(uncovered_gating_finding_types(&scanners, &[]).is_empty());
    }

    #[test]
    fn sole_source_failure_uncovers_its_type() {
        let scanners = [
            FakeScanner {
                id: "clamav",
                input_kind_content: true,
                finding_types: &[FindingType::Malware],
                available: true,
            }
            .resolved(),
            FakeScanner {
                id: "trivy",
                input_kind_content: true,
                finding_types: &[FindingType::Vuln],
                available: true,
            }
            .resolved(),
        ];
        let uncovered = uncovered_gating_finding_types(&scanners, &[failure("clamav")]);
        assert_eq!(uncovered, vec![FindingType::Malware]);
    }

    #[test]
    fn sibling_success_covers_the_type() {
        let scanners = [
            FakeScanner {
                id: "grype",
                input_kind_content: true,
                finding_types: &[FindingType::Vuln],
                available: true,
            }
            .resolved(),
            FakeScanner {
                id: "trivy",
                input_kind_content: true,
                finding_types: &[FindingType::Vuln],
                available: true,
            }
            .resolved(),
        ];
        let uncovered = uncovered_gating_finding_types(&scanners, &[failure("grype")]);
        assert!(uncovered.is_empty());
    }

    #[test]
    fn failure_of_a_non_gating_scanner_is_ignored() {
        let scanners = [FakeScanner {
            id: "license-scan",
            input_kind_content: true,
            finding_types: &[FindingType::License],
            available: true,
        }
        .resolved()];
        assert!(uncovered_gating_finding_types(&scanners, &[failure("license-scan")]).is_empty());
    }

    #[test]
    fn unknown_failed_scanner_id_is_tolerated() {
        let scanners = [FakeScanner {
            id: "grype",
            input_kind_content: true,
            finding_types: &[FindingType::Vuln],
            available: true,
        }
        .resolved()];
        assert!(uncovered_gating_finding_types(&scanners, &[failure("ghost")]).is_empty());
    }

    #[test]
    fn multiple_failures_report_every_dropped_gating_type_in_canonical_order() {
        let scanners = [
            FakeScanner {
                id: "trivy",
                input_kind_content: true,
                finding_types: &[FindingType::Vuln, FindingType::License],
                available: true,
            }
            .resolved(),
            FakeScanner {
                id: "clamav",
                input_kind_content: true,
                finding_types: &[FindingType::Malware],
                available: true,
            }
            .resolved(),
        ];
        let uncovered =
            uncovered_gating_finding_types(&scanners, &[failure("clamav"), failure("trivy")]);
        assert_eq!(uncovered, vec![FindingType::Vuln, FindingType::Malware]);
    }
}
