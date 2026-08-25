//! Scanner SDK: the [`ScannerPlugin`] trait, plugin registry, startup
//! resolution + tolerant fan-out, and the sandboxed CLI/Docker runtime.
//!
//! Rust port of `packages/scanner/src` (see `docs/ARCHITECTURE-RUST.md` §4.8).
//! Infrastructure-free by design: concrete I/O happens in callers/platforms,
//! and engine plugins live in the `scanners` crate behind its manifest.
#![forbid(unsafe_code)]

mod error;
mod orchestrate;
mod registry;
mod runtime;
mod types;

pub use error::ScanError;
pub use orchestrate::{
    ScannerFailure, ScannerFanoutResult, ScannerStreamConsumerEntry, consume_byte_stream,
    resolve_scanners, run_content_scanners, run_dependency_scanners, runtime_options_for,
    stream_consumers_for,
};
pub use registry::{
    RegistryError, SCANNER_PLUGINS, ScannerPluginRegistry, scanner_plugins, scanner_plugins_mut,
};
pub use runtime::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, DockerRunArgs, MAX_STDERR_BYTES,
    RunScannerCliInput, RuntimeOptions, assert_digest_pinned_image, docker_available,
    docker_scanner_run_args, host_bin_available, is_digest_pinned_image, run_cli_scanner,
    run_scanner_cli, scanner_cli_available, uses_docker,
};
pub use types::{
    ByteStream, ContentScanTarget, DependencyScanTarget, InputKind, ResolvedScanner, RunCtx,
    ScannerCapabilities, ScannerConfigContext, ScannerPlugin, ScannerRuntime,
    ScannerStreamConsumer, byte_stream_from_bytes, byte_stream_from_chunks, default_cli_runtime,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use scan_core::{FindingType, NormalizedFinding};
    use std::any::Any;
    use std::sync::Arc;

    struct MockDepsScanner {
        fail: bool,
        available: bool,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }

    fn vuln(id: &str) -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: Some(id.to_owned()),
            aliases: None,
            purl: None,
            package_name: None,
            package_version: None,
            severity: scan_core::Severity::High,
            cvss_score: None,
            fixed_version: None,
            title: None,
            description: None,
            data: None,
        }
    }

    #[async_trait::async_trait]
    impl ScannerPlugin for MockDepsScanner {
        fn id(&self) -> &'static str {
            "mock-deps"
        }
        fn display_name(&self) -> &'static str {
            "mock"
        }
        fn capabilities(&self) -> ScannerCapabilities {
            ScannerCapabilities {
                input_kind: InputKind::Dependencies,
                finding_types: &[FindingType::Vuln],
                network: false,
            }
        }
        fn version(&self) -> &'static str {
            "1"
        }
        fn config_from_env(
            &self,
            _env: &config::Env,
        ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
            self.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("config_from_env".to_owned());
            Ok(None)
        }
        fn available(&self, _cfg: &dyn Any, _opts: &RuntimeOptions) -> bool {
            self.available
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
            if self.fail {
                return Err(ScanError::runtime("scanner exploded"));
            }
            let _ = target;
            Ok(vec![vuln("V1")])
        }
    }

    fn test_env() -> config::Env {
        config::Env::load_from([("SCANNER_ENABLED", "true")]).expect("fixture env")
    }

    // ---- registry ----

    #[test]
    fn registers_and_indexes_plugins_by_input_kind() {
        let mut registry = ScannerPluginRegistry::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mk = || {
            Arc::new(MockDepsScanner { fail: false, available: true, seen: Arc::clone(&seen) })
                as Arc<dyn ScannerPlugin>
        };
        registry.register(mk()).unwrap();
        // A second distinct instance still collides on id (dup-id rejection).
        assert!(matches!(
            registry.register(mk()),
            Err(RegistryError::Duplicate(id)) if id == "mock-deps"
        ));

        assert!(registry.has("mock-deps"));
        assert_eq!(
            registry.lookup("mock-deps").map(|p| p.id().to_owned()).as_deref(),
            Some("mock-deps")
        );
        assert!(!registry.has("nope"));
        assert_eq!(registry.all().len(), 1);
        assert_eq!(registry.for_input_kind(InputKind::Dependencies).len(), 1);
        assert!(registry.for_input_kind(InputKind::Content).is_empty());
    }

    #[test]
    fn rejects_a_plugin_whose_declared_input_kind_has_no_matching_entry_point() {
        struct Broken;
        #[async_trait::async_trait]
        impl ScannerPlugin for Broken {
            fn id(&self) -> &'static str {
                "broken"
            }
            fn display_name(&self) -> &'static str {
                "broken"
            }
            fn capabilities(&self) -> ScannerCapabilities {
                ScannerCapabilities {
                    input_kind: InputKind::Content,
                    finding_types: &[FindingType::Vuln],
                    network: false,
                }
            }
            fn version(&self) -> &'static str {
                "1"
            }
            fn config_from_env(
                &self,
                _env: &config::Env,
            ) -> Result<Option<Arc<dyn Any + Send + Sync>>, ScanError> {
                Ok(None)
            }
            fn available(&self, _cfg: &dyn Any, _opts: &RuntimeOptions) -> bool {
                true
            }
            // implements_entry_point left defaulted to false — no scanContent.
        }
        let mut registry = ScannerPluginRegistry::new();
        let err = registry.register(Arc::new(Broken)).expect_err("missing entry point");
        assert!(
            err.to_string().contains(
                "scanner plugin broken declares inputKind 'content' but does not implement scanContent"
            ),
            "{err}"
        );
    }

    // ---- resolveScanners / fan-out ----

    #[tokio::test]
    async fn resolves_config_and_probes_availability_once_per_plugin() {
        let env = test_env();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let plugin: Arc<dyn ScannerPlugin> =
            Arc::new(MockDepsScanner { fail: false, available: true, seen: Arc::clone(&seen) });
        let resolved = resolve_scanners(&[Arc::clone(&plugin)], &env, false);
        assert_eq!(resolved.len(), 1);
        assert!(resolved[0].available);
        assert!(resolved[0].startup_error.is_none());
        assert_eq!(
            *seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
            vec!["config_from_env"]
        );
    }

    #[tokio::test]
    async fn fans_dependency_scanners_out_and_isolates_failures() {
        let env = test_env();
        let options = Arc::new(runtime_options_for(&env));
        let ctx = RunCtx::new(Arc::clone(&options));
        let mk = |fail: bool, available: bool| {
            Arc::new(MockDepsScanner {
                fail,
                available,
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
            }) as Arc<dyn ScannerPlugin>
        };
        let resolved =
            resolve_scanners(&[mk(false, true), mk(true, true), mk(false, false)], &env, false);
        let target = DependencyScanTarget::new("npm", [("lodash", "1.0.0")], None::<&str>);
        let result = run_dependency_scanners(&resolved, &target, &ctx).await;
        assert_eq!(result.attempted.len(), 2, "unavailable scanners are skipped");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].vuln_id.as_deref(), Some("V1"));
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].scanner, "mock-deps");
        assert_eq!(result.errors[0].error.to_string(), "scanner exploded");
    }

    #[test]
    fn global_registry_round_trips_through_accessors() {
        scanner_plugins_mut()
            .register(Arc::new(MockDepsScanner {
                fail: false,
                available: true,
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
            }))
            .ok(); // already registered on repeat runs of the suite
        assert!(scanner_plugins().has("mock-deps"));
    }
}
