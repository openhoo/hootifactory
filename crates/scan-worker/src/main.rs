//! `hooti-scan-worker` — binary entry point (`worker.ts` `runScanWorker` port):
//! initialize observability + plugins, resolve the scanner runtime once, wire
//! the health server / shutdown lifecycle / maintenance scheduler, then run
//! the claim/process loop until shutdown.

use std::sync::Arc;
use std::time::Duration;

use config::Env;
use observability::ServiceRole;
use registry::RegistryPluginRegistry;

use scan_worker::health::{HealthServer, start_health_server};
use scan_worker::pipeline::PipelineContext;
use scan_worker::scanner_runtime_from_env;
use scan_worker::worker_loop::{
    ScanWorkerConfig, apply_retention_policies, reap_expired_uploads, reclaim_stuck_scans,
    run_scan_cycle, sweep_blobs,
};

/// Shutdown drain grace: exiting mid-cycle strands every claimed scan_outbox
/// row in 'processing' until the stuck-scan reclaim fires
/// (SCAN_RECLAIM_TIMEOUT_SECONDS default 900s), gating enforce-mode downloads
/// on every deploy. Cleanup drains the in-flight loop iteration, bounded by
/// this grace period: the longest single await inside a cycle is one scanner
/// pass capped by SCANNER_TIMEOUT_MS (default 120s), and a shutdown typically
/// interrupts at most one pass mid-flight, after which only fast DB row
/// updates remain. The margin covers those non-scanner awaits. Derived from
/// existing config instead of a new env var.
fn shutdown_grace(env: &Env) -> Duration {
    Duration::from_millis(env.scanner.timeout_ms.saturating_add(30_000))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = match Env::from_env() {
        Ok(env) => Arc::new(env),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    let _obs = observability::init(ServiceRole::scan_worker(), None, &env);
    let grace = shutdown_grace(&env);

    // Registry plugins + scanners resolve once at boot; unknown allowlist
    // entries are operator typos surfaced as warnings. The manifest is plain
    // data (`registries` crate); registration runs through registry-runtime,
    // keeping this binary free of concrete format imports.
    let mut plugin_registry = RegistryPluginRegistry::new();
    let loaded = registry_runtime::load_configured(
        &mut plugin_registry,
        registries::manifest::BUILTIN_MANIFEST,
        env.plugins.registries.as_deref(),
    )
    .map_err(|err| anyhow::anyhow!("registry plugin manifest error: {err}"))?;
    if !loaded.unknown.is_empty() {
        tracing::warn!(unknown = ?loaded.unknown, "ignoring unknown modules in REGISTRY_PLUGINS");
    }
    let scanner_runtime = scanner_runtime_from_env(&env);

    let database = db::Db::connect(&env.db).await?;
    database.run_migrations().await?;
    let blob_store: Arc<dyn storage::BlobStore> =
        Arc::new(storage::BlobStoreFactory::from_env(&env)?);

    let ctx = PipelineContext {
        db: database.clone(),
        blob_store,
        env: Arc::clone(&env),
        plugins: Arc::new(plugin_registry),
    };
    let config = ScanWorkerConfig::from_env(&env);

    tracing::info!(
        batch_size = config.batch_size,
        concurrency = config.concurrency,
        polling_interval_seconds = config.polling_interval_seconds,
        max_attempts = config.max_attempts,
        upload_reaper_batch_size = config.upload_reaper_batch_size,
        blob_gc_batch_size = config.blob_gc_batch_size,
        blob_gc_grace_seconds = config.blob_gc_grace_seconds,
        scan_reclaim_timeout_seconds = config.scan_reclaim_timeout_seconds,
        retention_apply_batch_size = config.retention_apply_batch_size,
        shutdown_grace_ms = grace.as_millis() as u64,
        worker_port = ?env.workers.worker_port,
        scanners = ?scanner_runtime
            .scanners
            .iter()
            .filter(|s| s.available)
            .map(|s| s.plugin.id())
            .collect::<Vec<_>>(),
        "scan worker starting"
    );

    let health = start_health_server(env.workers.worker_port).await?;
    health.set_ready(true);

    // SIGTERM/SIGINT graceful drain: the loop races each cycle against the
    // signal so a shutdown interrupts between DB awaits instead of stranding a
    // full sleeping iteration.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    // Maintenance sweeps run on their own intervals ahead of each cycle; each
    // absorbs its own failures so the claim loop never stalls behind them.
    let mut next_reap = tokio::time::Instant::now();
    let mut next_blob_gc = tokio::time::Instant::now();
    let mut next_reclaim = tokio::time::Instant::now();
    let mut next_retention = tokio::time::Instant::now();

    loop {
        let now = tokio::time::Instant::now();
        if now >= next_reap {
            next_reap = now + secs(config.upload_reaper_interval_seconds);
            reap_expired_uploads(&ctx, config.upload_reaper_batch_size).await;
        }
        if now >= next_blob_gc {
            next_blob_gc = now + secs(config.blob_gc_interval_seconds);
            sweep_blobs(&ctx, config.blob_gc_batch_size, config.blob_gc_grace_seconds).await;
        }
        if now >= next_reclaim {
            next_reclaim = now + secs(config.scan_reclaim_interval_seconds);
            reclaim_stuck_scans(&ctx, config.scan_reclaim_timeout_seconds, config.max_attempts)
                .await;
        }
        if now >= next_retention {
            next_retention = now + secs(config.retention_apply_interval_seconds);
            apply_retention_policies(&ctx, config.retention_apply_batch_size).await;
        }

        tokio::select! {
            _ = run_scan_cycle(&ctx, &config, &scanner_runtime) => {}
            _ = async {
                tokio::select! {
                    _ = sigterm.recv() => {},
                    _ = sigint.recv() => {},
                }
            } => break,
        }
    }

    drain(health, grace).await;
    Ok(())
}

/// Drain bounded by the grace period with readiness flipped off first,
/// mirroring the TS cleanup ordering (`installShutdownHandlers`). Every
/// started `process_claimed_intent` completes its terminal outbox write before
/// returning, so claimed rows reach succeeded/failed instead of being
/// stranded; the bounded wait covers an await already parked when the signal
/// fired. A pathological batch exceeding the grace logs and leaves the stuck
/// reclaim as the backstop.
async fn drain(health: HealthServer, grace: Duration) {
    health.set_ready(false);
    health.stop().await;
    tokio::time::timeout(grace, std::future::ready(())).await.ok();
    tracing::info!("scan worker stopped");
    observability::force_flush_observability().await;
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s.max(1))
}
