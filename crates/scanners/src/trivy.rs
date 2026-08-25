//! Trivy filesystem (optionally client/server) content scanner — port of
//! `packages/scanner-trivy/src/index.ts`.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use hooti_core::strip_trailing_slashes;
use scan_core::{FindingType, NormalizedFinding, normalize_severity};
use scanner::{
    ContentScanTarget, InputKind, RunCtx, RunScannerCliInput, ScanError, ScannerCapabilities,
    ScannerPlugin, assert_digest_pinned_image, run_cli_scanner, scanner_cli_available,
};

/// Default Trivy image, digest-pinned. Overridable via `TRIVY_IMAGE`.
pub const DEFAULT_TRIVY_IMAGE: &str =
    "aquasec/trivy:latest@sha256:016eae51fdcf989332a5404af7e8f625cd5d95d7c0907a221d080a996f556500";

/// Plugin config resolved from the environment (`TrivyConfig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrivyConfig {
    pub image: String,
    /// Trivy client/server endpoint (`TRIVY_SERVER_URL`); enables network mode.
    pub server_url: Option<String>,
}

fn non_empty_string(value: &serde_json::Value) -> Option<String> {
    scan_core::as_string(value).map(ToOwned::to_owned)
}

fn string_field(parent: Option<&serde_json::Value>, key: &str) -> Option<String> {
    parent.and_then(|value| value.get(key)).and_then(non_empty_string)
}

/// Build the `trivy fs` argv for a target (`trivyFsArgs`).
#[must_use]
pub fn trivy_fs_args(target: &str, server_url: Option<&str>) -> Vec<String> {
    let mut args =
        vec!["fs".to_owned(), "--quiet".to_owned(), "--format".to_owned(), "json".to_owned()];
    if let Some(server_url) = server_url {
        args.push("--server".to_owned());
        args.push(server_url.to_owned());
    }
    args.push(target.to_owned());
    args
}

/// Parse `trivy fs --format json` output into normalized findings
/// (`parseTrivyFindings`). Tolerant `serde_json::Value` walking — sparse
/// results and missing vuln fields degrade to `None`, never panic.
#[must_use]
pub fn parse_trivy_findings(data: &serde_json::Value) -> Vec<NormalizedFinding> {
    let empty_vec = Vec::new();
    let results = data.get("Results").and_then(serde_json::Value::as_array).unwrap_or(&empty_vec);
    let mut findings = Vec::new();
    for result in results {
        let vulnerabilities = result
            .get("Vulnerabilities")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty_vec);
        for vulnerability in vulnerabilities {
            let identifier = vulnerability.get("PkgIdentifier");
            findings.push(NormalizedFinding {
                r#type: FindingType::Vuln,
                vuln_id: string_field(Some(vulnerability), "VulnerabilityID"),
                aliases: None,
                purl: string_field(identifier, "PURL"),
                package_name: string_field(Some(vulnerability), "PkgName"),
                package_version: string_field(Some(vulnerability), "InstalledVersion"),
                severity: normalize_severity(
                    vulnerability.get("Severity").map_or("", |s| s.as_str().unwrap_or("")),
                ),
                cvss_score: None,
                fixed_version: string_field(Some(vulnerability), "FixedVersion"),
                title: string_field(Some(vulnerability), "Title"),
                description: string_field(Some(vulnerability), "Description"),
                data: None,
            });
        }
    }
    findings
}

/// Parse trivy stdout (JSON decode + tolerant walk).
fn parse_trivy_output(text: &str) -> Result<Vec<NormalizedFinding>, ScanError> {
    Ok(parse_trivy_findings(&hooti_core::safe_json_parse(text)?))
}

/// Trivy scanner plugin (`trivyScanner`).
#[derive(Debug, Default)]
pub struct TrivyScanner;

#[async_trait]
impl ScannerPlugin for TrivyScanner {
    fn id(&self) -> &'static str {
        "trivy"
    }

    fn display_name(&self) -> &'static str {
        "Trivy"
    }

    fn capabilities(&self) -> ScannerCapabilities {
        ScannerCapabilities {
            input_kind: InputKind::Content,
            finding_types: &[FindingType::Vuln],
            network: false,
        }
    }

    fn version(&self) -> &'static str {
        "trivy"
    }

    fn config_from_env(
        &self,
        env: &config::Env,
    ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
        // Per-scanner env reads mirror the TS plugin contract exactly.
        let image = std::env::var("TRIVY_IMAGE").unwrap_or_else(|_| DEFAULT_TRIVY_IMAGE.to_owned());
        assert_digest_pinned_image(
            &image,
            "TRIVY_IMAGE",
            env.scanner.cli_runtime,
            env.is_production(),
        )?;
        let server_url = strip_trailing_slashes(std::env::var("TRIVY_SERVER_URL").ok().as_deref())
            .filter(|url| !url.is_empty())
            .map(ToOwned::to_owned);
        Ok(Some(Arc::new(TrivyConfig { image, server_url })))
    }

    fn available(&self, _cfg: &dyn Any, opts: &scanner::RuntimeOptions) -> bool {
        scanner_cli_available(&["trivy"], opts)
    }

    fn requires_external_runtime(&self, cfg: &dyn Any) -> bool {
        cfg.downcast_ref::<TrivyConfig>().is_some_and(|config| config.server_url.is_some())
    }

    fn implements_entry_point(&self) -> bool {
        true
    }

    // Manually desugared (`#[async_trait]` form): the `&dyn Any` config is
    // downcast BEFORE the boxed future is built, because a generator that
    // captures `cfg` across its `.await`s is not `Send`.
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
        let (image, server_url) = match cfg.downcast_ref::<TrivyConfig>() {
            Some(config) => (config.image.clone(), config.server_url.clone()),
            None => {
                return Box::pin(async { Err(ScanError::config("trivy config was not resolved")) });
            }
        };
        Box::pin(async move {
            let resolved_target = target.path.to_string_lossy().into_owned();
            let mut input =
                RunScannerCliInput::new((*ctx.options).clone(), image, resolved_target.as_str());
            input.args = trivy_fs_args(&resolved_target, server_url.as_deref());
            input.host_bins = vec!["trivy".to_owned()];
            // Server mode needs outbound network inside the sandbox.
            input.allow_network = server_url.is_some();
            run_cli_scanner("trivy", &input, parse_trivy_output, true).await
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn includes_server_mode_cli_args() {
        assert_eq!(
            trivy_fs_args("/tmp/pkg", Some("http://trivy:4954")),
            vec!["fs", "--quiet", "--format", "json", "--server", "http://trivy:4954", "/tmp/pkg",]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn omits_server_args_when_no_server_url_is_configured() {
        assert_eq!(
            trivy_fs_args("/tmp/pkg", None),
            vec!["fs", "--quiet", "--format", "json", "/tmp/pkg"]
                .into_iter()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn maps_trivy_json_vulnerabilities() {
        let findings = parse_trivy_findings(&serde_json::json!({
            "Results": [{
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2026-0001",
                    "Severity": "CRITICAL",
                    "PkgName": "openssl",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": "1.0.1",
                    "Title": "test vulnerability",
                    "PkgIdentifier": {"PURL": "pkg:apk/alpine/openssl@1.0.0"},
                }],
            }],
        }));
        assert_eq!(
            findings,
            vec![NormalizedFinding {
                r#type: FindingType::Vuln,
                vuln_id: Some("CVE-2026-0001".to_owned()),
                aliases: None,
                purl: Some("pkg:apk/alpine/openssl@1.0.0".to_owned()),
                package_name: Some("openssl".to_owned()),
                package_version: Some("1.0.0".to_owned()),
                severity: scan_core::Severity::Critical,
                cvss_score: None,
                fixed_version: Some("1.0.1".to_owned()),
                title: Some("test vulnerability".to_owned()),
                description: None,
                data: None,
            }]
        );
    }

    #[test]
    fn tolerates_sparse_json_shapes() {
        // No Results key.
        assert!(parse_trivy_findings(&serde_json::json!({})).is_empty());
        // A result with no Vulnerabilities, and a vuln missing every field.
        let findings = parse_trivy_findings(&serde_json::json!({
            "Results": [{}, {"Vulnerabilities": [{}]}],
        }));
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.severity, scan_core::Severity::Unknown);
        assert!(finding.vuln_id.is_none() && finding.purl.is_none());

        // Non-object shapes degrade to nothing rather than panicking.
        assert!(parse_trivy_findings(&serde_json::json!(null)).is_empty());
        assert!(parse_trivy_findings(&serde_json::json!("nope")).is_empty());
    }

    #[test]
    fn reports_external_runtime_only_with_a_server_url() {
        let with_server = TrivyConfig {
            image: DEFAULT_TRIVY_IMAGE.to_owned(),
            server_url: Some("http://t".to_owned()),
        };
        let without_server =
            TrivyConfig { image: DEFAULT_TRIVY_IMAGE.to_owned(), server_url: None };
        assert!(TrivyScanner.requires_external_runtime(&with_server));
        assert!(!TrivyScanner.requires_external_runtime(&without_server));
    }

    #[test]
    fn rejects_an_unpinned_image_under_the_production_docker_runtime() {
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
        let err = scanner::assert_digest_pinned_image(
            "aquasec/trivy:latest",
            "TRIVY_IMAGE",
            env.scanner.cli_runtime,
            true,
        )
        .expect_err("unpinned override must be rejected");
        assert!(err.to_string().contains("TRIVY_IMAGE must be pinned"), "{err}");
    }

    #[test]
    fn declares_a_digest_pinned_default_image_and_is_unavailable_when_disabled() {
        assert!(scanner::is_digest_pinned_image(DEFAULT_TRIVY_IMAGE));
        assert!(!scanner_cli_available(
            &["trivy"],
            &scanner::RuntimeOptions::new(config::ScannerCliRuntime::Disabled)
        ));
    }

    #[test]
    fn strips_trailing_slashes_from_the_server_url() {
        let config =
            resolve_trivy_config_for_test(Some(DEFAULT_TRIVY_IMAGE), Some("http://trivy:4954/"));
        assert_eq!(config.server_url.as_deref(), Some("http://trivy:4954"));
        let none = resolve_trivy_config_for_test(Some(DEFAULT_TRIVY_IMAGE), None);
        assert_eq!(none.server_url, None);
    }

    /// Test seam mirroring `configFromEnv`'s pure parts over explicit inputs.
    fn resolve_trivy_config_for_test(
        image_env: Option<&str>,
        server_env: Option<&str>,
    ) -> TrivyConfig {
        TrivyConfig {
            image: image_env.unwrap_or(DEFAULT_TRIVY_IMAGE).to_owned(),
            server_url: strip_trailing_slashes(server_env)
                .filter(|url| !url.is_empty())
                .map(ToOwned::to_owned),
        }
    }
}
