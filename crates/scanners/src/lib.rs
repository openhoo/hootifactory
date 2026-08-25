//! Built-in scanner engines: heuristic malware/advisories, OSV.dev, Grype,
//! Trivy, and ClamAV, plus the static [`manifest::SCANNER_MANIFEST`] loader.
//!
//! Rust port of `packages/scanner-{heuristic,osv,grype,trivy,clamav}` and
//! `packages/scanner-runtime` (see `docs/ARCHITECTURE-RUST.md` §2). Apps never
//! import these concretely except through the manifest exported here.
#![forbid(unsafe_code)]

mod clamav;
mod grype;
mod heuristic;
mod manifest;
mod osv;
mod trivy;

pub use clamav::{
    ClamavConfig, ClamavScanner, DEFAULT_CLAMAV_IMAGE, clam_av_signature_from_line,
    parse_clam_av_cli_findings, parse_clam_av_rest_findings,
};
pub use grype::{DEFAULT_GRYPE_IMAGE, GrypeConfig, GrypeScanner, parse_grype_matches};
pub use heuristic::{
    ADVISORIES, Advisory, EicarStreamConsumer, HeuristicDepsScanner, HeuristicMalwareScanner,
    is_version_vulnerable, scan_dependencies_against_advisories, scan_for_malware,
};
pub use manifest::{
    LoadScannersResult, SCANNER_MANIFEST, create_scanner_runtime, load_configured_scanners,
    scanner_manifest_ids, scanner_runtime_options_from_env,
};
pub use osv::{
    OsvConfig, OsvScanResult, OsvScanner, cvss_score_to_severity, osv_scan_dependencies,
    parse_cvss_v2, parse_cvss_v3, resolve_osv_config, round_up1,
};
pub use trivy::{
    DEFAULT_TRIVY_IMAGE, TrivyConfig, TrivyScanner, parse_trivy_findings, trivy_fs_args,
};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod surface {
    /// Compile-time guarantee that the six-plugin manifest is constructible
    /// through the public surface and dispatches by declared input kind.
    #[test]
    fn the_manifest_exposes_all_six_engines() {
        use scanner::InputKind;

        use super::*;

        let kinds: Vec<(&str, InputKind)> = SCANNER_MANIFEST
            .iter()
            .map(|plugin| (plugin.id(), plugin.capabilities().input_kind))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("heuristic-malware", InputKind::Stream),
                ("heuristic-deps", InputKind::Dependencies),
                ("grype", InputKind::Content),
                ("trivy", InputKind::Content),
                ("clamav", InputKind::Content),
                ("osv", InputKind::Dependencies),
            ]
        );
        // Baselines are exactly the offline heuristics.
        let baselines: Vec<&str> =
            SCANNER_MANIFEST.iter().filter(|p| p.baseline()).map(|p| p.id()).collect();
        assert_eq!(baselines, vec!["heuristic-malware", "heuristic-deps"]);
        // Only OSV reaches the network at scan time.
        let networked: Vec<&str> =
            SCANNER_MANIFEST.iter().filter(|p| p.capabilities().network).map(|p| p.id()).collect();
        assert_eq!(networked, vec!["osv"]);
    }
}
