//! Scanner-runtime resolution — port of `apps/scan-worker/src/scan-runtime.ts`.

use config::ScannerCliRuntime;
use scanner::{ResolvedScanner, ScannerRuntime, uses_docker};
use scanners::create_scanner_runtime;

/// Whether CLI scanners would execute directly on the host instead of inside
/// the hardened Docker sandbox: `SCANNER_CLI_RUNTIME=host`, or `auto` without
/// a reachable Docker daemon.
#[must_use]
pub fn scanner_cli_runs_on_host(options: &scanner::RuntimeOptions) -> bool {
    match options.cli_runtime {
        ScannerCliRuntime::Host => true,
        ScannerCliRuntime::Auto => !uses_docker(options),
        _ => false,
    }
}

/// The operator-facing warning for an unsandboxed scanner runtime, or `None`
/// when CLI scanners run sandboxed (or not at all). Host mode applies none of
/// the Docker hardening — no network isolation, read-only filesystem, cap
/// drops, or memory/pids caps; only the scan timeout bounds a scanner run — so
/// a malicious artifact exercises scanner binaries with the worker's full
/// privileges.
#[must_use]
pub fn unsandboxed_scanner_runtime_warning(options: &scanner::RuntimeOptions) -> Option<String> {
    if !scanner_cli_runs_on_host(options) {
        return None;
    }
    Some(
        [
            "scanner CLI runtime resolves to host: scanner binaries run unsandboxed on this machine",
            "(no network/filesystem/capability/memory isolation; only SCANNER_TIMEOUT_MS applies)",
            "use SCANNER_CLI_RUNTIME=docker (or auto with a reachable Docker daemon) in production",
        ]
        .join("; "),
    )
}

fn content_scanners(runtime: &ScannerRuntime) -> Vec<&ResolvedScanner> {
    runtime
        .scanners
        .iter()
        .filter(|s| s.plugin.capabilities().input_kind == scanner::InputKind::Content)
        .collect()
}

/// Whether any content (byte/file) scanner can actually run.
#[must_use]
pub fn external_content_scanner_available(runtime: &ScannerRuntime) -> bool {
    content_scanners(runtime).iter().any(|s| s.available)
}

/// Whether the operator intends external content scanning — either the CLI
/// runtime is enabled, or a content scanner was explicitly pointed at an
/// endpoint. Lets the worker stay fail-closed when external scanning was
/// requested but is unavailable.
#[must_use]
pub fn external_content_scanner_requested(runtime: &ScannerRuntime) -> bool {
    if runtime.options.cli_runtime != ScannerCliRuntime::Disabled {
        return true;
    }
    content_scanners(runtime)
        .iter()
        .any(|s| s.config.as_deref().is_some_and(|cfg| s.plugin.requires_external_runtime(cfg)))
}

/// Fail-closed check: external scanning was requested but no content scanner
/// is available (`shouldFailForMissingExternalScanner`).
#[must_use]
pub fn should_fail_for_missing_external_scanner(runtime: &ScannerRuntime) -> bool {
    external_content_scanner_requested(runtime) && !external_content_scanner_available(runtime)
}

/// The operator-facing message naming the configured CLI runtime and the
/// content scanners that could not run (`unavailableExternalScannerMessage`).
#[must_use]
pub fn unavailable_external_scanner_message(runtime: &ScannerRuntime) -> String {
    let names = content_scanners(runtime)
        .into_iter()
        .map(|s| s.plugin.display_name())
        .collect::<Vec<_>>()
        .join(", ");
    [
        "external content scanning is configured but no content scanner is available",
        &format!("(SCANNER_CLI_RUNTIME={})", cli_runtime_label(runtime)),
        &format!(
            "set SCANNER_CLI_RUNTIME=disabled for heuristic-only scanning or make a content scanner available{}",
            if names.is_empty() { String::new() } else { format!(" ({names})") }
        ),
    ]
    .join("; ")
}

fn cli_runtime_label(runtime: &ScannerRuntime) -> &'static str {
    match runtime.options.cli_runtime {
        ScannerCliRuntime::Auto => "auto",
        ScannerCliRuntime::Docker => "docker",
        ScannerCliRuntime::Host => "host",
        ScannerCliRuntime::Disabled => "disabled",
    }
}

/// Resolve every registered scanner's config + availability against the
/// environment, once per process (`scannerRuntimeFromEnv`). Warns once when
/// the resolved CLI runtime is unsandboxed host execution — always, not only
/// in production: the trade-off is otherwise invisible.
///
/// # Panics
/// Never: registry access recovers poisoned locks (SDK parity).
pub fn scanner_runtime_from_env(env: &config::Env) -> ScannerRuntime {
    let mut registry = scanner::ScannerPluginRegistry::new();
    let loaded = scanners::load_configured_scanners(&mut registry, env.plugins.scanners.as_deref());
    let runtime = create_scanner_runtime(&registry, env);
    if !loaded.unknown.is_empty() {
        tracing::warn!(unknown = ?loaded.unknown, "ignoring unknown scanners in SCANNERS");
    }
    if let Some(warning) = unsandboxed_scanner_runtime_warning(&runtime.options) {
        tracing::warn!(
            warning,
            cli_runtime = ?runtime.options.cli_runtime,
            "unsandboxed scanner runtime"
        );
    }
    runtime
}
