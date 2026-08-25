//! Offline, always-available baseline engines — port of
//! `packages/scanner-heuristic/src` (`malware.ts` EICAR stream consumer +
//! `advisories.ts` built-in dependency advisory DB + the two plugin impls).
//!
//! Both scanners are irreducible baselines: zero dependencies, no network, no
//! runtime probes, so a zero-config deployment still gates known-bad artifacts.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use scan_core::{FindingType, NormalizedFinding, Severity};
use scanner::{
    DependencyScanTarget, InputKind, RunCtx, ScanError, ScannerCapabilities, ScannerPlugin,
    ScannerStreamConsumer,
};

// ---- advisories.ts ----

/// A built-in advisory powering the offline, deterministic heuristic scanner.
#[derive(Clone, Copy, Debug)]
pub struct Advisory {
    /// Advisory identifier (e.g. `HOOT-2024-0001`).
    pub id: &'static str,
    /// Canonical severity.
    pub severity: Severity,
    /// Human summary surfaced as the finding title.
    pub summary: &'static str,
    /// First patched release; `None` = no patched release exists (always flagged).
    pub fixed_version: Option<&'static str>,
}

/// Built-in advisory DB. Exact entries from the TS source; a `BTreeMap` keeps
/// iteration deterministic.
pub static ADVISORIES: std::sync::LazyLock<BTreeMap<&'static str, Advisory>> =
    std::sync::LazyLock::new(|| {
        BTreeMap::from([
            (
                "evil-dep",
                Advisory {
                    id: "HOOT-2024-0001",
                    severity: Severity::Critical,
                    summary: "Known-malicious dependency",
                    // No patched release exists: a known-malicious dependency is
                    // vulnerable at every version, so leaving `fixed_version`
                    // unset keeps it always-flagged.
                    fixed_version: None,
                },
            ),
            (
                "left-pad-vuln",
                Advisory {
                    id: "HOOT-2024-0002",
                    severity: Severity::High,
                    summary: "Prototype pollution in left-pad-vuln",
                    fixed_version: Some("1.3.1"),
                },
            ),
            (
                "log4shell-js",
                Advisory {
                    id: "HOOT-2024-0003",
                    severity: Severity::Critical,
                    summary: "Remote code execution via lookup substitution",
                    fixed_version: Some("2.17.0"),
                },
            ),
        ])
    });

/// Whether the given `installed` version string is still vulnerable to an
/// advisory fixed in `fixed_version`. Fail-safe: when no fixed version is
/// known, or either side cannot be safely interpreted as a concrete dotted
/// release (unparseable, a pre-release, or an upper-bound `<`/`<=` range), the
/// dependency is treated as vulnerable so a patched release is never assumed
/// by mistake. Bit-exact port of the TS comparator.
#[must_use]
pub fn is_version_vulnerable(installed: &str, fixed_version: Option<&str>) -> bool {
    let Some(fixed) = fixed_version else { return true };
    match compare_release_versions(installed, fixed) {
        None => true,
        Some(ordering) => ordering.is_lt(),
    }
}

/// Compares two dotted release versions (ecosystem-agnostic, semver-style).
/// `None` when either side has no safely parseable numeric release.
fn compare_release_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let left = parse_release_fields(a)?;
    let right = parse_release_fields(b)?;
    Some(
        left.into_iter()
            .zip(right.into_iter().chain(std::iter::repeat(0)))
            .map(|(l, r)| l.cmp(&r))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal),
    )
}

/// Numeric release fields of a version, or `None` when none can be safely parsed.
///
/// Fail-safe by design: upper-bound ranges (`<` / `<=`) and pre-release
/// versions cannot be reduced to a single comparable release without risking a
/// false "patched" verdict, so they are rejected (→ vulnerable) rather than guessed.
fn parse_release_fields(version: &str) -> Option<Vec<u64>> {
    let trimmed = version.trim();
    if trimmed.starts_with('<') {
        return None;
    }
    // Drop leading lower-bound range operators / `v` prefix, keeping only the
    // leading dotted numeric release (e.g. `^1.2.3` → 1.2.3). JS `\s` covers
    // Unicode whitespace; `char::is_whitespace` matches that set for our uses.
    let release = trimmed.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '^' | '~' | '>' | '=' | 'v')
    });
    let mut fields = Vec::new();
    let mut rest = release;
    loop {
        let digits_len = rest.chars().take_while(char::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let (digits, tail) = rest.split_at(digits_len);
        fields.push(digits.parse::<u64>().ok()?);
        if let Some(stripped) = tail.strip_prefix('.') {
            rest = stripped;
        } else {
            rest = tail;
            break;
        }
    }
    // Anything trailing the numeric release (pre-release/build suffix) makes
    // the version unparseable — it sorts below its stable release, so guessing
    // would overstate it.
    if !rest.is_empty() {
        return None;
    }
    Some(fields)
}

/// Heuristic dependency scan against the built-in advisory DB.
#[must_use]
pub fn scan_dependencies_against_advisories(
    deps: &BTreeMap<String, String>,
    purl_type: Option<&str>,
) -> Vec<NormalizedFinding> {
    deps.iter()
        .filter_map(|(name, version)| {
            let adv = ADVISORIES.get(name.as_str())?;
            is_version_vulnerable(version, adv.fixed_version).then(|| NormalizedFinding {
                r#type: FindingType::Vuln,
                vuln_id: Some(adv.id.to_owned()),
                aliases: None,
                purl: purl_type.map(|purl_type| format!("pkg:{purl_type}/{name}@{version}")),
                package_name: Some(name.clone()),
                package_version: Some(version.clone()),
                severity: adv.severity,
                cvss_score: None,
                fixed_version: adv.fixed_version.map(ToOwned::to_owned),
                title: Some(adv.summary.to_owned()),
                description: None,
                data: None,
            })
        })
        .collect()
}

// ---- malware.ts ----

/// Standard antivirus test signature (ClamAV/heuristic detect it).
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
/// Retained tail length: a signature split across two reads still matches.
const EICAR_TAIL_BYTES: usize = EICAR.len().saturating_sub(1);

fn eicar_finding() -> NormalizedFinding {
    NormalizedFinding {
        r#type: FindingType::Malware,
        vuln_id: Some("EICAR-TEST".to_owned()),
        aliases: None,
        purl: None,
        package_name: None,
        package_version: None,
        severity: Severity::Critical,
        cvss_score: None,
        fixed_version: None,
        title: Some("EICAR antivirus test signature detected".to_owned()),
        description: None,
        data: None,
    }
}

/// Stream consumer scanning for the EICAR signature across chunk boundaries
/// (retaining the last N-1 bytes), without ever buffering the whole artifact.
#[derive(Debug, Default)]
pub struct EicarStreamConsumer {
    found: bool,
    tail: Vec<u8>,
}

impl EicarStreamConsumer {
    /// An empty consumer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn searchable_contains_signature(bytes: &[u8]) -> bool {
        bytes.windows(EICAR.len()).any(|window| window == EICAR)
    }
}

impl ScannerStreamConsumer for EicarStreamConsumer {
    fn update(&mut self, chunk: &[u8]) {
        if self.found || chunk.is_empty() {
            return;
        }
        let mut searchable = std::mem::take(&mut self.tail);
        searchable.extend_from_slice(chunk);
        if Self::searchable_contains_signature(&searchable) {
            self.found = true;
            self.tail = Vec::new();
            return;
        }
        self.tail = if EICAR_TAIL_BYTES > 0 && !searchable.is_empty() {
            searchable[searchable.len().saturating_sub(EICAR_TAIL_BYTES)..].to_vec()
        } else {
            Vec::new()
        };
    }

    fn findings(&self) -> Vec<NormalizedFinding> {
        if self.found { vec![eicar_finding()] } else { Vec::new() }
    }
}

/// Heuristic malware scan (EICAR signature) over a full byte buffer.
#[must_use]
pub fn scan_for_malware(bytes: &[u8]) -> Vec<NormalizedFinding> {
    let mut consumer = EicarStreamConsumer::new();
    consumer.update(bytes);
    consumer.findings()
}

// ---- index.ts plugin impls ----

/// Offline, deterministic dependency advisory scan (`heuristicDependencyScanner`).
#[derive(Debug, Default)]
pub struct HeuristicDepsScanner;

/// Offline malware signature scan — streamed baseline (`heuristicMalwareScanner`).
#[derive(Debug, Default)]
pub struct HeuristicMalwareScanner;

fn null_config() -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
    Ok(None)
}

fn always_available(_cfg: &dyn Any, _opts: &scanner::RuntimeOptions) -> bool {
    true
}

#[async_trait]
impl ScannerPlugin for HeuristicDepsScanner {
    fn id(&self) -> &'static str {
        "heuristic-deps"
    }

    fn display_name(&self) -> &'static str {
        "Hootifactory advisory scanner"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Dependencies,
            finding_types: &[FindingType::Vuln],
            network: false,
        }
    }

    fn baseline(&self) -> bool {
        true
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn db_version(&self) -> Option<&'static str> {
        Some("builtin")
    }

    fn config_from_env(
        &self,
        _env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        null_config()
    }

    fn available(&self, cfg: &dyn Any, opts: &scanner::RuntimeOptions) -> bool {
        always_available(cfg, opts)
    }

    fn implements_entry_point(&self) -> bool {
        true
    }

    async fn scan_dependencies(
        &self,
        _cfg: &dyn Any,
        target: &DependencyScanTarget,
        _ctx: &RunCtx,
    ) -> Result<Vec<NormalizedFinding>, ScanError> {
        Ok(scan_dependencies_against_advisories(&target.deps, target.purl_type.as_deref()))
    }
}

#[async_trait]
impl ScannerPlugin for HeuristicMalwareScanner {
    fn id(&self) -> &'static str {
        "heuristic-malware"
    }

    fn display_name(&self) -> &'static str {
        "Hootifactory signature scanner"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Stream,
            finding_types: &[FindingType::Malware],
            network: false,
        }
    }

    fn baseline(&self) -> bool {
        true
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn db_version(&self) -> Option<&'static str> {
        Some("builtin")
    }

    fn config_from_env(
        &self,
        _env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        null_config()
    }

    fn available(&self, cfg: &dyn Any, opts: &scanner::RuntimeOptions) -> bool {
        always_available(cfg, opts)
    }

    fn implements_entry_point(&self) -> bool {
        true
    }

    fn create_stream_consumer(&self, _cfg: &dyn Any) -> Option<Box<dyn ScannerStreamConsumer>> {
        Some(Box::new(EicarStreamConsumer::new()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const EICAR_TEXT: &str =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    fn eicar_finding_expected() -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Malware,
            vuln_id: Some("EICAR-TEST".to_owned()),
            aliases: None,
            purl: None,
            package_name: None,
            package_version: None,
            severity: Severity::Critical,
            cvss_score: None,
            fixed_version: None,
            title: Some("EICAR antivirus test signature detected".to_owned()),
            description: None,
            data: None,
        }
    }

    fn deps(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    // ---- advisories.test.ts ----

    #[test]
    fn does_not_flag_dependencies_on_or_above_the_fixed_version() {
        assert!(
            scan_dependencies_against_advisories(&deps(&[("log4shell-js", "2.17.0")]), None)
                .is_empty()
        );
        assert!(
            scan_dependencies_against_advisories(&deps(&[("left-pad-vuln", "1.3.1")]), None)
                .is_empty()
        );
        assert!(
            scan_dependencies_against_advisories(&deps(&[("log4shell-js", "2.18.0")]), None)
                .is_empty()
        );
        assert!(
            scan_dependencies_against_advisories(&deps(&[("left-pad-vuln", "2.0.0")]), None)
                .is_empty()
        );
        // Range operators / `v` prefix on a patched release still clear the gate.
        assert!(
            scan_dependencies_against_advisories(&deps(&[("log4shell-js", "^2.17.1")]), None)
                .is_empty()
        );
        assert!(
            scan_dependencies_against_advisories(&deps(&[("left-pad-vuln", "v1.4.0")]), None)
                .is_empty()
        );
        // Differing field counts compare numerically ("2.17" == "2.17.0").
        assert!(
            scan_dependencies_against_advisories(&deps(&[("log4shell-js", "2.17")]), None)
                .is_empty()
        );
    }

    #[test]
    fn flags_dependencies_strictly_below_the_fixed_version() {
        let findings =
            scan_dependencies_against_advisories(&deps(&[("log4shell-js", "2.16.0")]), None);
        let finding = &findings[0];
        assert_eq!(finding.vuln_id.as_deref(), Some("HOOT-2024-0003"));
        assert_eq!(finding.package_name.as_deref(), Some("log4shell-js"));
        assert_eq!(finding.package_version.as_deref(), Some("2.16.0"));
        assert_eq!(finding.fixed_version.as_deref(), Some("2.17.0"));

        let ids: Vec<_> = scan_dependencies_against_advisories(
            &deps(&[("left-pad-vuln", "1.3.0"), ("log4shell-js", "2.16.0")]),
            None,
        )
        .into_iter()
        .map(|f| f.vuln_id.unwrap())
        .collect();
        assert_eq!(ids, vec!["HOOT-2024-0002", "HOOT-2024-0003"]);
    }

    #[test]
    fn flags_unparseable_versions_fail_safe() {
        let ids: Vec<_> = scan_dependencies_against_advisories(
            &deps(&[("log4shell-js", "latest"), ("left-pad-vuln", "")]),
            None,
        )
        .into_iter()
        .map(|f| f.vuln_id.unwrap())
        .collect();
        assert_eq!(ids, vec!["HOOT-2024-0002", "HOOT-2024-0003"]);
    }

    #[test]
    fn flags_no_fix_advisories_at_every_version_and_ignores_unknown_deps() {
        let ids: Vec<_> =
            scan_dependencies_against_advisories(&deps(&[("evil-dep", "9.9.9")]), None)
                .into_iter()
                .map(|f| f.vuln_id.unwrap())
                .collect();
        assert_eq!(ids, vec!["HOOT-2024-0001"]);
        assert!(
            scan_dependencies_against_advisories(
                &deps(&[("safe", "1.0.0"), ("another-dep", "2.0.0")]),
                None
            )
            .is_empty()
        );
    }

    #[test]
    fn emits_a_purl_when_a_purl_type_is_provided() {
        let findings =
            scan_dependencies_against_advisories(&deps(&[("evil-dep", "^1.2.3")]), Some("npm"));
        let first = &findings[0];
        assert_eq!(first.purl.as_deref(), Some("pkg:npm/evil-dep@^1.2.3"));
        // A known-malicious dependency has no patched release to report.
        assert!(first.fixed_version.is_none());

        let findings =
            scan_dependencies_against_advisories(&deps(&[("evil-dep", "1.0.0")]), Some("npm"));
        assert_eq!(findings[0].purl.as_deref(), Some("pkg:npm/evil-dep@1.0.0"));
    }

    #[test]
    fn flags_dependencies_from_the_builtin_advisory_database_in_order() {
        let findings = scan_dependencies_against_advisories(
            &deps(&[("evil-dep", "^1.2.3"), ("safe", "1.0.0"), ("left-pad-vuln", "~1.0.0")]),
            None,
        );
        let ids: Vec<_> = findings.iter().map(|f| f.vuln_id.as_deref().unwrap()).collect();
        assert_eq!(ids, vec!["HOOT-2024-0001", "HOOT-2024-0002"]);
        assert_eq!(findings[0].package_name.as_deref(), Some("evil-dep"));
        assert_eq!(findings[0].package_version.as_deref(), Some("^1.2.3"));
    }

    #[test]
    fn version_comparator_matrix_matches_the_ts_source() {
        assert!(is_version_vulnerable("1.0.0", None));
        assert!(is_version_vulnerable("2.16.0", Some("2.17.0")));
        assert!(!is_version_vulnerable("2.17.0", Some("2.17.0")));
        assert!(!is_version_vulnerable("2.18.0", Some("2.17.0")));
        // Numeric, not lexicographic comparison.
        assert!(is_version_vulnerable("2.9.0", Some("2.10.0")));
        assert!(!is_version_vulnerable("2.10.0", Some("2.9.0")));
        // Pre-release suffixes fail safe as vulnerable (they sort below stable).
        assert!(is_version_vulnerable("2.17.0-rc1", Some("2.17.0")));
        assert!(is_version_vulnerable("2.16.9-rc1", Some("2.17.0")));
        // Upper-bound ranges fail safe as vulnerable.
        assert!(is_version_vulnerable("<2.17.0", Some("2.17.0")));
        assert!(is_version_vulnerable("<=2.18.0", Some("2.17.0")));
        // Unparseable either side fails safe as vulnerable.
        assert!(is_version_vulnerable("latest", Some("2.17.0")));
        assert!(is_version_vulnerable("2.17.0", Some("unknown")));
        // Lower-bound range operators / `v` prefix are stripped before comparing.
        assert!(!is_version_vulnerable(">=2.17.0", Some("2.17.0")));
        assert!(!is_version_vulnerable("  v2.17.0", Some("2.17.0")));
    }

    // ---- index.test.ts (malware half) ----

    #[test]
    fn detects_the_eicar_signature_within_the_scanned_bytes() {
        let bytes = format!("prefix {EICAR_TEXT} suffix");
        assert_eq!(scan_for_malware(bytes.as_bytes()), vec![eicar_finding_expected()]);
        assert!(scan_for_malware(b"plain package bytes").is_empty());
    }

    #[test]
    fn detects_the_eicar_signature_far_into_the_stream() {
        let mut bytes = vec![0u8; 8192];
        bytes.extend_from_slice(EICAR);
        assert_eq!(scan_for_malware(&bytes), vec![eicar_finding_expected()]);
    }

    #[test]
    fn detects_the_eicar_signature_across_chunk_boundaries() {
        let mut consumer = EicarStreamConsumer::new();
        let split = EICAR_TEXT.len() / 2;
        let (head, tail) = EICAR_TEXT.split_at(split);
        consumer.update(format!("prefix {head}").as_bytes());
        assert!(consumer.findings().is_empty(), "no premature detection");
        consumer.update(format!("{tail} suffix").as_bytes());
        assert_eq!(consumer.findings(), vec![eicar_finding_expected()]);
    }

    #[test]
    fn retains_exactly_the_last_n_minus_one_bytes_between_chunks() {
        let sig = EICAR;
        let mut consumer = EicarStreamConsumer::new();
        // One byte of the signature arrives, then the rest in the next chunk.
        consumer.update(&sig[..1]);
        assert!(consumer.findings().is_empty());
        consumer.update(&sig[1..]);
        assert_eq!(consumer.findings(), vec![eicar_finding_expected()]);
    }

    #[test]
    fn stops_matching_after_a_detection() {
        let mut consumer = EicarStreamConsumer::new();
        consumer.update(EICAR_TEXT.as_bytes());
        consumer.update(b"more data");
        assert_eq!(consumer.findings(), vec![eicar_finding_expected()]);
    }

    // ---- index.test.ts (plugin halves) ----

    fn env() -> config::Env {
        config::Env::load_from([("SCANNER_ENABLED", "true")]).expect("fixture env")
    }

    #[tokio::test]
    async fn the_dependency_scanner_is_an_always_on_offline_baseline() {
        let scanner = HeuristicDepsScanner;
        assert!(scanner.baseline());
        assert_eq!(scanner.capabilities().input_kind, InputKind::Dependencies);
        assert!(scanner.config_from_env(&env()).unwrap().is_none());
        assert!(scanner.available(&() as &dyn Any, &Default::default()));

        let ctx =
            RunCtx::new(Arc::new(scanner::RuntimeOptions::new(config::ScannerCliRuntime::Host)));
        let target = DependencyScanTarget::new("npm", [("evil-dep", "1.0.0")], Some("npm"));
        let findings = scanner.scan_dependencies(&() as &dyn Any, &target, &ctx).await.unwrap();
        assert_eq!(
            findings.iter().map(|f| f.vuln_id.as_deref()).collect::<Vec<_>>(),
            [Some("HOOT-2024-0001")]
        );
        assert_eq!(findings[0].purl.as_deref(), Some("pkg:npm/evil-dep@1.0.0"));
    }

    #[test]
    fn the_malware_scanner_is_an_always_on_streamed_baseline() {
        let scanner = HeuristicMalwareScanner;
        assert!(scanner.baseline());
        assert_eq!(scanner.capabilities().input_kind, InputKind::Stream);
        assert!(scanner.available(&() as &dyn Any, &Default::default()));
        let mut consumer =
            scanner.create_stream_consumer(&() as &dyn Any).expect("factory present");
        consumer.update(format!("x {EICAR_TEXT} y").as_bytes());
        assert_eq!(consumer.findings(), vec![eicar_finding_expected()]);
    }
}
