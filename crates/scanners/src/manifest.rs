//! The built-in scanner set and its operator-driven loading — port of
//! `packages/scanner-runtime/src` (`manifest.ts` + `loader.ts`).
//!
//! Discovery is static: this module is the single place naming concrete
//! scanner plugins; the operator allowlist (`SCANNERS`) only selects which get
//! registered at startup.

use std::sync::Arc;

use scanner::{
    RuntimeOptions, ScannerPlugin, ScannerPluginRegistry, ScannerRuntime, resolve_scanners,
};

use crate::clamav::ClamavScanner;
use crate::grype::GrypeScanner;
use crate::heuristic::{HeuristicDepsScanner, HeuristicMalwareScanner};
use crate::osv::OsvScanner;
use crate::trivy::TrivyScanner;

/// The built-in scanners in registration order (`SCANNER_MANIFEST`). Instances
/// are stateless unit structs, so shared `Arc`s are safe to hand out.
pub static SCANNER_MANIFEST: std::sync::LazyLock<Vec<Arc<dyn ScannerPlugin>>> =
    std::sync::LazyLock::new(|| {
        vec![
            Arc::new(HeuristicMalwareScanner),
            Arc::new(HeuristicDepsScanner),
            Arc::new(GrypeScanner),
            Arc::new(TrivyScanner),
            Arc::new(ClamavScanner),
            Arc::new(OsvScanner),
        ]
    });

/// The ids of [`SCANNER_MANIFEST`] (test/diagnostic convenience).
#[must_use]
pub fn scanner_manifest_ids() -> Vec<&'static str> {
    SCANNER_MANIFEST.iter().map(|plugin| plugin.id()).collect()
}

/// Outcome of [`load_configured_scanners`] (`LoadScannersResult`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadScannersResult {
    /// Scanner ids registered into the registry (skipping already-registered).
    pub registered: Vec<String>,
    /// Allowlist entries that matched no manifest scanner (operator typos).
    pub unknown: Vec<String>,
}

/// Register the built-in scanners into `registry`, filtered by the operator
/// allowlist (`loadConfiguredScanners`).
///
/// An unset allowlist registers the whole manifest, so a zero-config deployment
/// scans with everything available; `SCANNERS=grype,osv` narrows the set
/// without a code change. Returns the registered ids plus any allowlist entries
/// that matched nothing, so the caller can warn on typos.
///
/// The offline baseline scanners are irreducible: the allowlist narrows the
/// optional/external set but can never disable the always-on malware/advisory
/// gate (`baseline()` plugins are registered even when not allowlisted).
#[must_use]
pub fn load_configured_scanners(
    registry: &mut ScannerPluginRegistry,
    enabled: Option<&[String]>,
) -> LoadScannersResult {
    let allowed: Option<std::collections::HashSet<&String>> =
        enabled.map(|ids| ids.iter().collect());
    let manifest_ids: std::collections::HashSet<&str> =
        SCANNER_MANIFEST.iter().map(|plugin| plugin.id()).collect();

    let mut registered = Vec::new();
    for plugin in SCANNER_MANIFEST.iter() {
        let id = plugin.id();
        if let Some(allowed) = &allowed
            && !plugin.baseline()
            && !allowed.contains(&id.to_owned())
        {
            continue;
        }
        if registry.has(id) {
            continue;
        }
        if registry.register(Arc::clone(plugin)).is_ok() {
            registered.push(id.to_owned());
        }
    }

    // Allowlist entries that matched no manifest scanner, deduped in given order.
    let mut unknown = Vec::new();
    if let Some(enabled) = enabled {
        let mut reported: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for id in enabled {
            if !manifest_ids.contains(id.as_str()) && reported.insert(id.as_str()) {
                unknown.push(id.clone());
            }
        }
    }
    LoadScannersResult { registered, unknown }
}

/// Build the generic, cross-scanner runtime knobs from the environment
/// (`scannerRuntimeOptionsFromEnv` over the validated `Env.scanner` group).
#[must_use]
pub fn scanner_runtime_options_from_env(env: &config::Env) -> RuntimeOptions {
    RuntimeOptions::from_env(&env.scanner)
}

/// Resolve every registered scanner's config + availability once, against the
/// process environment (`createScannerRuntime`). The returned runtime is what
/// the worker hands to the generic fan-out helpers.
///
/// Callers should treat any [`scanner::ResolvedScanner::startup_error`] as a
/// boot failure (the TS resolver threw at startup); resolution records them so
/// the process can fail closed explicitly instead of unwinding.
#[must_use]
pub fn create_scanner_runtime(
    registry: &ScannerPluginRegistry,
    env: &config::Env,
) -> ScannerRuntime {
    let options = Arc::new(scanner_runtime_options_from_env(env));
    let scanners = resolve_scanners(&registry.all(), env, env.is_production());
    ScannerRuntime { options, scanners }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use scanner::InputKind;

    fn env_with(pairs: &[(&str, &str)]) -> config::Env {
        let mut pairs = pairs.to_vec();
        pairs.push(("SCANNER_ENABLED", "true"));
        config::Env::load_from(pairs).expect("fixture env")
    }

    #[test]
    fn names_every_builtin_scanner_exactly_once() {
        let ids = scanner_manifest_ids();
        assert_eq!(new_set(&ids).len(), ids.len(), "duplicate manifest id");
        for expected in ["heuristic-malware", "heuristic-deps", "grype", "trivy", "clamav", "osv"] {
            assert!(ids.contains(&expected), "missing {expected}");
        }
    }

    fn new_set<'a>(items: &[&'a str]) -> std::collections::HashSet<&'a str> {
        items.iter().copied().collect()
    }

    #[test]
    fn registers_the_whole_manifest_when_no_allowlist_is_given() {
        let mut registry = ScannerPluginRegistry::new();
        let result = load_configured_scanners(&mut registry, None);
        assert_eq!(
            sort(result.registered.iter().map(String::as_str)),
            sort(scanner_manifest_ids().into_iter())
        );
        assert!(result.unknown.is_empty());
    }

    fn sort<'a>(items: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
        let mut out: Vec<&str> = items.collect();
        out.sort_unstable();
        out
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn allowlist_selects_optional_scanners_and_always_keeps_the_baseline() {
        let mut registry = ScannerPluginRegistry::new();
        let result = load_configured_scanners(&mut registry, Some(&strings(&["grype", "bogus"])));
        // grype was allowlisted; both heuristic baselines are always registered.
        assert_eq!(
            sort(result.registered.iter().map(String::as_str)),
            vec!["grype", "heuristic-deps", "heuristic-malware"]
        );
        assert!(!registry.has("osv"));
        assert!(!registry.has("trivy"));
        assert_eq!(result.unknown, vec!["bogus".to_owned()]);
    }

    #[test]
    fn an_omitting_allowlist_still_registers_both_baselines() {
        let mut registry = ScannerPluginRegistry::new();
        let _ = load_configured_scanners(&mut registry, Some(&strings(&["grype"])));
        assert!(registry.has("heuristic-malware"));
        assert!(registry.has("heuristic-deps"));
    }

    #[test]
    fn reloading_skips_already_registered_plugins() {
        let mut registry = ScannerPluginRegistry::new();
        let _ = load_configured_scanners(&mut registry, Some(&strings(&["grype"])));
        let second = load_configured_scanners(&mut registry, None);
        // Only the previously-unregistered optional scanners appear as new.
        assert_eq!(
            sort(second.registered.iter().map(String::as_str)),
            vec!["clamav", "osv", "trivy"]
        );
    }

    #[test]
    fn duplicate_allowlist_entries_report_unknown_once() {
        let mut registry = ScannerPluginRegistry::new();
        let result =
            load_configured_scanners(&mut registry, Some(&strings(&["nope", "nope", "osv"])));
        assert_eq!(result.unknown, vec!["nope".to_owned()]);
        assert!(result.registered.contains(&"osv".to_owned()));
    }

    #[test]
    fn create_scanner_runtime_resolves_registered_scanners_once() {
        let env = env_with(&[]);
        let mut registry = ScannerPluginRegistry::new();
        let _ = load_configured_scanners(
            &mut registry,
            Some(&strings(&["heuristic-malware", "heuristic-deps"])),
        );
        let runtime = create_scanner_runtime(&registry, &env);
        assert_eq!(
            sort(runtime.scanners.iter().map(|s| s.plugin.id())),
            vec!["heuristic-deps", "heuristic-malware"]
        );
        assert!(runtime.scanners.iter().all(|s| s.available));
        assert!(runtime.scanners.iter().all(|s| s.startup_error.is_none()));

        // Baseline capabilities flow through the manifest unchanged.
        let malware = registry.lookup("heuristic-malware").unwrap();
        assert!(malware.baseline());
        assert_eq!(malware.capabilities().input_kind, InputKind::Stream);
        assert_eq!(malware.db_version(), Some("builtin"));
    }

    #[test]
    fn runtime_options_map_from_env_scanner_fields() {
        let env = env_with(&[
            ("SCANNER_CLI_RUNTIME", "host"),
            ("SCANNER_TIMEOUT_MS", "5000"),
            ("SCANNER_MAX_OUTPUT_BYTES", "4096"),
            ("SCANNER_DOCKER_COMMAND", "podman"),
            ("SCANNER_DOCKER_MEMORY", "512m"),
            ("SCANNER_DOCKER_CPUS", "1.5"),
            ("SCANNER_DOCKER_PIDS_LIMIT", "128"),
            ("SCANNER_DOCKER_STORAGE_SIZE", "2g"),
        ]);
        let options = scanner_runtime_options_from_env(&env);
        assert_eq!(options.cli_runtime, config::ScannerCliRuntime::Host);
        assert_eq!(options.timeout.as_millis(), 5_000);
        assert_eq!(options.max_output_bytes, 4_096);
        assert_eq!(options.docker_command, "podman");
        assert_eq!(options.docker_memory, "512m");
        assert_eq!(options.docker_cpus, "1.5");
        assert_eq!(options.docker_pids_limit, 128);
        assert_eq!(options.docker_storage_size.as_deref(), Some("2g"));

        // Defaults mirror the docker-compose defaults.
        let defaults = scanner_runtime_options_from_env(&env_with(&[]));
        assert_eq!(defaults.cli_runtime, config::ScannerCliRuntime::Docker);
        assert_eq!(defaults.timeout.as_millis(), 120_000);
        assert_eq!(defaults.max_output_bytes, 32 * 1024 * 1024);
        assert_eq!(defaults.docker_command, "docker");
        assert!(defaults.docker_storage_size.is_none());
    }
}
