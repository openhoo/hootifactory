//! Startup resolution + tolerant fan-out over the registered scanner set.
//!
//! Port of `packages/scanner/src/orchestrate.ts`.

use std::any::Any;
use std::sync::Arc;

use futures::stream::{self, StreamExt};
use scan_core::NormalizedFinding;

use crate::error::ScanError;
use crate::runtime::RuntimeOptions;
use crate::types::{
    ByteStream, ContentScanTarget, DependencyScanTarget, InputKind, ResolvedScanner, RunCtx,
    ScannerPlugin, ScannerStreamConsumer,
};

/// A per-scanner failure during a fan-out; the caller decides how to surface it.
#[derive(Debug)]
pub struct ScannerFailure {
    /// The failing scanner's registration id.
    pub scanner: String,
    /// The failure (`error.to_string()` matches the TS error message).
    pub error: hooti_core::BoxError,
}

/// The outcome of fanning a set of scanners out over one payload. `attempted`
/// names every scanner that ran, so a caller can stay fail-closed by detecting
/// the all-failed case (`!attempted.is_empty() && errors.len() == attempted.len()`).
#[derive(Debug, Default)]
pub struct ScannerFanoutResult {
    /// Findings from every healthy scanner.
    pub findings: Vec<NormalizedFinding>,
    /// Per-scanner failures (healthy findings are never discarded).
    pub errors: Vec<ScannerFailure>,
    /// Every scanner id that ran, in resolution order.
    pub attempted: Vec<String>,
}

/// Build the generic runtime knobs once for a resolution pass so
/// `config_from_env` and `available` observe identical knobs.
#[must_use]
pub fn runtime_options_for(env: &config::Env) -> RuntimeOptions {
    RuntimeOptions::from_env(&env.scanner)
}

/// Resolve every registered scanner's own config from the environment and probe
/// its availability — once, at startup. `config_from_env` runs here, so a
/// plugin's startup-time validation (e.g. requiring a digest-pinned image in
/// production) surfaces exactly like the old central env schema did.
///
/// Unlike the TS resolver — which threw on a plugin misconfiguration and took
/// the worker down — a failing plugin is recorded in
/// [`ResolvedScanner::startup_error`] with `available == false`, letting the
/// caller refuse to start (fail closed) without process-global unwinding.
#[must_use]
pub fn resolve_scanners(
    plugins: &[Arc<dyn ScannerPlugin>],
    env: &config::Env,
    is_production: bool,
) -> Vec<ResolvedScanner> {
    // Plugins derive production/runtime facts from the validated Env itself;
    // `is_production` stays an explicit argument to mirror the TS context.
    let _ = is_production;
    let options = runtime_options_for(env);
    plugins.iter().map(|plugin| resolve_one(plugin, env, &options)).collect()
}

fn resolve_one(
    plugin: &Arc<dyn ScannerPlugin>,
    env: &config::Env,
    options: &RuntimeOptions,
) -> ResolvedScanner {
    match plugin.config_from_env(env) {
        Ok(config) => {
            // TS hands the resolved config to the probe even when it is null;
            // model null configs with a zero-sized placeholder so probes stay
            // total (baseline probes ignore their config anyway).
            let placeholder: Arc<dyn Any + Send + Sync> = Arc::new(());
            let cfg = config.as_deref().unwrap_or(placeholder.as_ref());
            let available = plugin.available(cfg, options);
            ResolvedScanner { plugin: Arc::clone(plugin), config, available, startup_error: None }
        }
        Err(startup_error) => ResolvedScanner {
            plugin: Arc::clone(plugin),
            config: None,
            available: false,
            startup_error: Some(Arc::new(startup_error)),
        },
    }
}

/// One available `stream`-input scanner paired with its fresh consumer.
pub struct ScannerStreamConsumerEntry {
    /// The owning resolved scanner.
    pub scanner: Arc<dyn ScannerPlugin>,
    /// The per-artifact consumer fed the artifact byte stream.
    pub consumer: Box<dyn ScannerStreamConsumer>,
}

impl std::fmt::Debug for ScannerStreamConsumerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannerStreamConsumerEntry")
            .field("scanner", &self.scanner.id())
            .field("consumer", &"<consumer>")
            .finish()
    }
}

/// Make one consumer per available `stream`-input scanner over the artifact
/// byte stream; unavailable scanners, other input kinds, and plugins without a
/// consumer factory are skipped (`streamConsumersFor`).
#[must_use]
pub fn stream_consumers_for(scanners: &[ResolvedScanner]) -> Vec<ScannerStreamConsumerEntry> {
    let mut out = Vec::new();
    for resolved in scanners {
        if !resolved.available || resolved.plugin.capabilities().input_kind != InputKind::Stream {
            continue;
        }
        let placeholder: Arc<dyn Any + Send + Sync> = Arc::new(());
        let cfg = resolved.config.as_deref().unwrap_or(placeholder.as_ref());
        if let Some(consumer) = resolved.plugin.create_stream_consumer(cfg) {
            out.push(ScannerStreamConsumerEntry {
                scanner: Arc::clone(&resolved.plugin),
                consumer,
            });
        }
    }
    out
}

/// Drive a fresh [`ScannerStreamConsumer`] over a whole artifact [`ByteStream`]
/// (the default shape of a plugin's stream scan implementation).
///
/// # Errors
/// Propagates stream read failures.
pub async fn consume_byte_stream(
    mut consumer: Box<dyn ScannerStreamConsumer>,
    mut stream: ByteStream,
) -> std::io::Result<Vec<NormalizedFinding>> {
    while let Some(chunk) = stream.next().await {
        consumer.update(&chunk?);
    }
    Ok(consumer.findings())
}

/// Fan the available `content`-input scanners out over a materialized artifact
/// (`runContentScanners`). Individual scanner failures are tolerated: they land
/// in [`ScannerFanoutResult::errors`] instead of discarding healthy findings.
#[must_use]
pub async fn run_content_scanners(
    scanners: &[ResolvedScanner],
    target: &ContentScanTarget,
    ctx: &RunCtx,
) -> ScannerFanoutResult {
    let selected: Vec<ResolvedScanner> = scanners
        .iter()
        .filter(|resolved| {
            resolved.available && resolved.plugin.capabilities().input_kind == InputKind::Content
        })
        .cloned()
        .collect();
    fan_out(selected, |plugin, config| async move {
        let placeholder: Arc<dyn Any + Send + Sync> = Arc::new(());
        let cfg = config.as_deref().unwrap_or(placeholder.as_ref());
        plugin.scan_content(cfg, target, ctx).await
    })
    .await
}

/// Fan the available `dependencies`-input scanners out over a resolved
/// dependency set (`runDependencyScanners`), tolerating individual failures.
#[must_use]
pub async fn run_dependency_scanners(
    scanners: &[ResolvedScanner],
    target: &DependencyScanTarget,
    ctx: &RunCtx,
) -> ScannerFanoutResult {
    let selected: Vec<ResolvedScanner> = scanners
        .iter()
        .filter(|resolved| {
            resolved.available
                && resolved.plugin.capabilities().input_kind == InputKind::Dependencies
        })
        .cloned()
        .collect();
    fan_out(selected, |plugin, config| async move {
        let placeholder: Arc<dyn Any + Send + Sync> = Arc::new(());
        let cfg = config.as_deref().unwrap_or(placeholder.as_ref());
        plugin.scan_dependencies(cfg, target, ctx).await
    })
    .await
}

/// One queued fan-out attempt: scanner id, resolved config, plugin handle.
type ScanAttempt = (String, Option<Arc<dyn Any + Send + Sync>>, Arc<dyn ScannerPlugin>);

/// Run every selected scanner concurrently (TS `Promise.all`) and tolerate
/// individual failures: a flaky scanner is reported in `errors` instead of
/// discarding the findings the healthy scanners already produced.
async fn fan_out<F, Fut>(selected: Vec<ResolvedScanner>, run: F) -> ScannerFanoutResult
where
    F: Fn(Arc<dyn ScannerPlugin>, Option<Arc<dyn Any + Send + Sync>>) -> Fut,
    Fut: Future<Output = Result<Vec<NormalizedFinding>, ScanError>>,
{
    let attempts: Vec<ScanAttempt> = selected
        .into_iter()
        .map(|resolved| (resolved.plugin.id().to_owned(), resolved.config.clone(), resolved.plugin))
        .collect();

    let results: Vec<(String, Result<Vec<NormalizedFinding>, ScanError>)> = stream::iter(attempts)
        .map(|(id, config, plugin)| {
            let fut = run(plugin, config);
            async move { (id, fut.await) }
        })
        .buffer_unordered(usize::MAX)
        .collect()
        .await;

    let mut out = ScannerFanoutResult::default();
    for (scanner, result) in results {
        out.attempted.push(scanner.clone());
        match result {
            Ok(findings) => out.findings.extend(findings),
            Err(error) => out.errors.push(ScannerFailure { scanner, error: error.into() }),
        }
    }
    out
}
