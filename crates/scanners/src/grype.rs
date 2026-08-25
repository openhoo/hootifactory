//! Grype (Syft SBOM + vulnerability) content scanner — port of
//! `packages/scanner-grype/src/index.ts`.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use scan_core::{FindingType, NormalizedFinding, normalize_severity};
use scanner::{
    ContentScanTarget, InputKind, RunCtx, RunScannerCliInput, ScanError, ScannerCapabilities,
    ScannerPlugin, assert_digest_pinned_image, run_cli_scanner, scanner_cli_available,
};

/// Default Grype image, digest-pinned. Overridable via `GRYPE_IMAGE`.
pub const DEFAULT_GRYPE_IMAGE: &str =
    "anchore/grype:latest@sha256:e5b03c0ec0bc20a9eaaf84c2dcc97d9890f4dfb4381fce26bffc7dd8527c3d9d";

/// Plugin config resolved from the environment (`GrypeConfig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrypeConfig {
    pub image: String,
}

fn non_empty_string(value: &serde_json::Value) -> Option<String> {
    scan_core::as_string(value).map(ToOwned::to_owned)
}

/// Parse `grype -o json` output into normalized findings
/// (`parseGrypeMatches`). Tolerant `serde_json::Value` walking mirrors the TS
/// zod looseObject chain — missing/mismatched fields degrade to `None`, and a
/// match row always yields a finding. Never panics.
///
/// # Errors
/// [`ScanError::Json`] when the text is not valid JSON at all.
pub fn parse_grype_matches(text: &str) -> Result<Vec<NormalizedFinding>, ScanError> {
    let decoded = hooti_core::safe_json_parse(text)?;
    let empty_vec = Vec::new();
    let matches =
        decoded.get("matches").and_then(serde_json::Value::as_array).unwrap_or(&empty_vec);
    let mut findings = Vec::with_capacity(matches.len());
    for row in matches {
        let vulnerability = row.get("vulnerability");
        let artifact = row.get("artifact");
        let fixed_version = vulnerability
            .and_then(|v| v.get("fix"))
            .and_then(|fix| fix.get("versions"))
            .and_then(serde_json::Value::as_array)
            .and_then(|versions| versions.first())
            .and_then(non_empty_string);
        findings.push(NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: vulnerability.and_then(|v| v.get("id")).and_then(non_empty_string),
            aliases: None,
            purl: artifact.and_then(|a| a.get("purl")).and_then(non_empty_string),
            package_name: artifact.and_then(|a| a.get("name")).and_then(non_empty_string),
            package_version: artifact.and_then(|a| a.get("version")).and_then(non_empty_string),
            severity: normalize_severity(
                vulnerability
                    .and_then(|v| v.get("severity"))
                    .map_or("", |s| s.as_str().unwrap_or("")),
            ),
            cvss_score: None,
            fixed_version,
            title: None,
            description: None,
            data: None,
        });
    }
    Ok(findings)
}

/// Grype scanner plugin (`grypeScanner`).
#[derive(Debug, Default)]
pub struct GrypeScanner;

#[async_trait]
impl ScannerPlugin for GrypeScanner {
    fn id(&self) -> &'static str {
        "grype"
    }

    fn display_name(&self) -> &'static str {
        "Grype"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Content,
            finding_types: &[FindingType::Vuln],
            network: false,
        }
    }

    fn version(&self) -> &'static str {
        "grype"
    }

    fn config_from_env(
        &self,
        env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        // GRYPE_IMAGE is per-scanner config read outside the shared schema,
        // mirroring the TS plugin contract exactly.
        let image = std::env::var("GRYPE_IMAGE").unwrap_or_else(|_| DEFAULT_GRYPE_IMAGE.to_owned());
        assert_digest_pinned_image(
            &image,
            "GRYPE_IMAGE",
            env.scanner.cli_runtime,
            env.is_production(),
        )?;
        Ok(Some(Arc::new(GrypeConfig { image })))
    }

    fn available(&self, _cfg: &dyn Any, opts: &scanner::RuntimeOptions) -> bool {
        scanner_cli_available(&["grype"], opts)
    }
    fn implements_entry_point(&self) -> bool {
        true
    }

    // Manually desugared (`#[async_trait]` form): the `&dyn Any` config is
    // downcast BEFORE the boxed future is built, because a generator that
    // captures `cfg` across its `.await`s is not `Send` (`dyn Any` is not
    // `Sync`).
    #[allow(clippy::type_complexity)]
    fn scan_content<'life0, 'life1, 'life2, 'life3, 'async_trait>(
        &'life0 self,
        cfg: &'life1 dyn Any,
        target: &'life2 ContentScanTarget,
        ctx: &'life3 RunCtx,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<NormalizedFinding>, ScanError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        Self: 'async_trait,
    {
        let image = match cfg.downcast_ref::<GrypeConfig>() {
            Some(config) => config.image.clone(),
            None => {
                return Box::pin(async { Err(ScanError::config("grype config was not resolved")) });
            }
        };
        Box::pin(async move {
            let resolved_target = target.path.to_string_lossy().into_owned();
            let mut input =
                RunScannerCliInput::new((*ctx.options).clone(), image, resolved_target.as_str());
            input.args = vec![resolved_target.clone(), "-o".to_owned(), "json".to_owned()];
            input.host_bins = vec!["grype".to_owned()];
            run_cli_scanner("grype", &input, parse_grype_matches, true).await
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn maps_grype_json_matches_to_normalized_findings() {
        let findings = parse_grype_matches(
            r#"{"matches": [{
                "vulnerability": {"id": "CVE-2026-1000", "severity": "High", "fix": {"versions": ["1.2.0"]}},
                "artifact": {"name": "lodash", "version": "1.0.0", "purl": "pkg:npm/lodash@1.0.0"}
            }]}"#,
        )
        .unwrap();
        assert_eq!(
            findings,
            vec![NormalizedFinding {
                r#type: FindingType::Vuln,
                vuln_id: Some("CVE-2026-1000".to_owned()),
                aliases: None,
                purl: Some("pkg:npm/lodash@1.0.0".to_owned()),
                package_name: Some("lodash".to_owned()),
                package_version: Some("1.0.0".to_owned()),
                severity: scan_core::Severity::High,
                cvss_score: None,
                fixed_version: Some("1.2.0".to_owned()),
                title: None,
                description: None,
                data: None,
            }]
        );
    }

    #[test]
    fn tolerates_missing_fields_and_json_without_matches() {
        let findings = parse_grype_matches(r#"{"matches": [{}]}"#).unwrap();
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.r#type, FindingType::Vuln);
        assert_eq!(finding.severity, scan_core::Severity::Unknown);
        assert!(finding.vuln_id.is_none());
        assert!(finding.package_name.is_none());
        assert!(finding.purl.is_none());
        assert!(finding.fixed_version.is_none());

        assert!(parse_grype_matches("{}").unwrap().is_empty());
        assert!(parse_grype_matches(r#"{"matches": []}"#).unwrap().is_empty());
        // Non-object shapes degrade to no matches rather than panicking.
        assert!(parse_grype_matches("[]").unwrap().is_empty());
        assert!(parse_grype_matches("null").unwrap().is_empty());
    }

    #[test]
    fn throws_on_non_json_scanner_output() {
        assert!(parse_grype_matches("not json").is_err());
    }

    #[test]
    fn declares_a_digest_pinned_default_image_and_rejects_unpinned_overrides_in_production_docker()
    {
        let env = config::Env::load_from([
            ("SCANNER_ENABLED", "true"),
            ("SCANNER_CLI_RUNTIME", "docker"),
            // Full production-mode validation requires every guarded secret to
            // be overridden, even though this fixture only exercises the
            // scanner settings.
            ("NODE_ENV", "production"),
            ("SESSION_SECRET", "test-session-secret-not-a-dev-default"),
            ("S3_ACCESS_KEY_ID", "test-s3-access-key"),
            ("S3_SECRET_ACCESS_KEY", "test-s3-secret-key"),
            ("DATABASE_URL", "postgres://ci:ci@localhost:5432/hooti_test"),
            ("REGISTRY_JWT_PRIVATE_KEY", "test-private-key"),
            ("REGISTRY_JWT_PUBLIC_KEY", "test-public-key"),
        ])
        .expect("fixture env");
        // Default (digest-pinned) image passes under production docker.
        let config = GrypeScanner.config_from_env(&env).unwrap().unwrap();
        let config = config.downcast_ref::<GrypeConfig>().unwrap();
        assert!(scanner::is_digest_pinned_image(&config.image));

        // An unpinned override fails closed with the exact message.
        // SAFETY-free injection: the pure guard is re-checked here because the
        // plugin reads process env directly (TS parity); this asserts the guard
        // itself rather than mutating process state.
        let err = scanner::assert_digest_pinned_image(
            "anchore/grype:latest",
            "GRYPE_IMAGE",
            env.scanner.cli_runtime,
            true,
        )
        .expect_err("unpinned image must be rejected");
        assert!(err.to_string().contains("GRYPE_IMAGE must be pinned"), "{err}");
    }

    #[test]
    fn is_unavailable_on_the_disabled_runtime() {
        assert!(!scanner_cli_available(
            &["grype"],
            &scanner::RuntimeOptions::new(config::ScannerCliRuntime::Disabled)
        ));
    }
}
