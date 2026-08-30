//! Stored-byte scanning — port of `apps/scan-worker/src/scan-bytes.ts`.
//!
//! Streams the CAS blob once, feeding every `stream`-input scanner
//! incrementally and (when content scanners are available) writing a single
//! temp file all content scanners share. In heuristic-only mode no content
//! scanner is available, so no file is written and the blob is never fully
//! buffered. Fail-closed gating lives here: a failed or startup-unavailable
//! scanner that was the sole source of a gating finding type aborts the scan.

use bytes::Bytes;
use futures::StreamExt;
use scan_core::NormalizedFinding;
use scanner::{
    ContentScanTarget, ResolvedScanner, RunCtx, ScannerFailure, ScannerRuntime,
    run_content_scanners, stream_consumers_for,
};
use storage::{BlobStore, blob_key};

pub use crate::scan_gating::{gating_finding_types, uncovered_gating_finding_types};

/// The outcome of one stored-payload scan attempt (`StoredByteScanResult`).
#[derive(Debug, Default)]
pub struct StoredByteScanResult {
    pub available: bool,
    pub scanned_payload: bool,
    pub findings: Vec<NormalizedFinding>,
}

/// Byte store seam: the subset of [`BlobStore`] the scan reads through.
pub type BlobByteStore = dyn BlobStore;

/// Input for [`scan_stored_bytes`] (`StoredByteScanInput`).
pub struct StoredByteScanInput<'a> {
    pub digest: &'a str,
    pub scanner_runtime: &'a ScannerRuntime,
    pub scanned_blob_digests: &'a mut std::collections::HashSet<String>,
    /// Tolerate an absent object (manifest-graph roots may be blob-less).
    pub allow_missing: bool,
    /// Environment for size caps + scratch dir (`SCAN_MAX_BYTES`,
    /// `SCAN_SCRATCH_DIR`).
    pub env: &'a config::Env,
    /// Storage seam; production callers pass the real store.
    pub blob_store: std::sync::Arc<BlobByteStore>,
}

type ScanResult = Result<StoredByteScanResult, crate::WorkerError>;
impl std::fmt::Debug for StoredByteScanInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredByteScanInput")
            .field("digest", &self.digest)
            .field("allow_missing", &self.allow_missing)
            .finish_non_exhaustive()
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, crate::WorkerError> {
    Err(crate::WorkerError(msg.into()))
}

/// Canonical CAS storage key for an artifact digest string.
fn cas_key(digest: &str) -> Result<String, crate::WorkerError> {
    storage::assert_digest(digest)
        .map(|d| blob_key(&d))
        .map_err(|_| crate::WorkerError(format!("invalid artifact digest {digest}")))
}

/// Filesystem-safe name for the shared temp payload (TS
/// `digest.replace(/[^a-z0-9]/gi, "_")`).
fn sanitize_file_name(digest: &str) -> String {
    digest.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// Stream the blob once into consumers + optional temp file
/// (`scanStoredByteStream`). Dropping the stream on failure detaches this
/// consumer without keeping the source socket alive behind a retry.
async fn scan_stored_byte_stream(
    store: &BlobByteStore,
    digest: &str,
    consumers: &mut [Box<dyn scanner::ScannerStreamConsumer>],
    path: Option<&std::path::Path>,
    max_bytes: u64,
) -> Result<Vec<NormalizedFinding>, crate::WorkerError> {
    use tokio::io::AsyncWriteExt;

    let key = cas_key(digest)?;
    let mut stream = store.get_stream(&key);
    let mut file = match path {
        Some(path) => Some(
            tokio::fs::File::create(path)
                .await
                .map_err(|e| crate::WorkerError(format!("temp file create failed: {e}")))?,
        ),
        None => None,
    };
    let mut size: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let chunk: Bytes =
            chunk.map_err(|e| crate::WorkerError(format!("blob {digest} read failed: {e}")))?;
        size += chunk.len() as u64;
        if size > max_bytes {
            observability::span::add_span_event(
                "scan.bytes_too_large",
                &[("artifact.size", serde_json::Value::from(size))],
            );
            return err(format!("blob {digest} exceeds SCAN_MAX_BYTES ({size} > {max_bytes})"));
        }
        for consumer in consumers.iter_mut() {
            consumer.update(&chunk);
        }
        if let Some(file) = file.as_mut() {
            file.write_all(&chunk)
                .await
                .map_err(|e| crate::WorkerError(format!("temp file write failed: {e}")))?;
        }
    }
    if let Some(file) = file.as_mut() {
        file.flush()
            .await
            .map_err(|e| crate::WorkerError(format!("temp file flush failed: {e}")))?;
    }
    Ok(consumers.iter_mut().flat_map(consumer_findings).collect())
}

// Box<dyn ScannerStreamConsumer> is not Clone/Send-bounded for flat_map's FnMut
// boxing; a small adapter keeps the closure borrow-free.
fn consumer_findings(
    consumer: &mut Box<dyn scanner::ScannerStreamConsumer>,
) -> Vec<NormalizedFinding> {
    consumer.findings()
}

struct ContentScannerPlan {
    scanners: Vec<ResolvedScanner>,
    available_ids: Vec<&'static str>,
    unavailable: Vec<ScannerFailure>,
}

impl ContentScannerPlan {
    fn from_runtime(runtime: &ScannerRuntime) -> Self {
        let scanners: Vec<ResolvedScanner> = runtime
            .scanners
            .iter()
            .filter(|scanner| {
                scanner.plugin.capabilities().input_kind == scanner::InputKind::Content
            })
            .cloned()
            .collect();
        let available_ids = scanners
            .iter()
            .filter(|scanner| scanner.available)
            .map(|scanner| scanner.plugin.id())
            .collect();
        let unavailable = scanners
            .iter()
            .filter(|scanner| !scanner.available)
            .map(|scanner| ScannerFailure {
                scanner: scanner.plugin.id().to_owned(),
                error: format!("{} is unavailable", scanner.plugin.id()).into(),
            })
            .collect();
        Self { scanners, available_ids, unavailable }
    }

    fn should_run(&self) -> bool {
        !self.available_ids.is_empty()
    }
}

struct ScratchGuard(Option<std::path::PathBuf>);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn prepare_payload_path(
    env: &config::Env,
    digest: &str,
    required: bool,
) -> Result<(ScratchGuard, Option<std::path::PathBuf>), crate::WorkerError> {
    if !required {
        return Ok((ScratchGuard(None), None));
    }
    let base = env.scanner.scratch_dir.trim_end_matches('/');
    std::fs::create_dir_all(base)
        .map_err(|error| crate::WorkerError(format!("scratch dir setup failed: {error}")))?;
    let temp = tempfile::Builder::new()
        .prefix("scan-")
        .tempdir_in(base)
        .map_err(|error| crate::WorkerError(format!("scratch dir setup failed: {error}")))?;
    let payload = temp.path().join(sanitize_file_name(digest));
    Ok((ScratchGuard(Some(temp.keep())), Some(payload)))
}

async fn verify_blob(
    store: &BlobByteStore,
    digest: &str,
    allow_missing: bool,
    max_bytes: u64,
) -> Result<bool, crate::WorkerError> {
    let stat_key = cas_key(digest)?;
    let stat = store
        .stat(&stat_key)
        .await
        .map_err(|error| crate::WorkerError(format!("blob stat failed for {digest}: {error}")))?;
    let Some(stat) = stat else {
        observability::span::add_span_event(
            "scan.bytes_missing",
            &[("artifact.digest", serde_json::Value::from(digest))],
        );
        return if allow_missing {
            Ok(false)
        } else {
            err(format!("blob bytes missing for artifact {digest}"))
        };
    };
    observability::span::set_active_span_attributes([
        ("scan.bytes.available", serde_json::Value::from(true)),
        ("artifact.size", serde_json::Value::from(stat.size)),
        ("scan.max_bytes", serde_json::Value::from(max_bytes)),
    ]);
    if stat.size <= max_bytes {
        return Ok(true);
    }
    observability::span::add_span_event(
        "scan.bytes_too_large",
        &[("artifact.size", serde_json::Value::from(stat.size))],
    );
    err(format!("blob {digest} exceeds SCAN_MAX_BYTES ({} > {max_bytes})", stat.size))
}

fn ensure_external_runtime(runtime: &ScannerRuntime) -> Result<(), crate::WorkerError> {
    if !crate::scan_runtime::should_fail_for_missing_external_scanner(runtime) {
        return Ok(());
    }
    observability::span::add_span_event(
        "scan.external_unavailable",
        &[(
            "scan.cli_runtime",
            serde_json::Value::from(format!("{:?}", runtime.options.cli_runtime)),
        )],
    );
    tracing::warn!(
        cli_runtime = ?runtime.options.cli_runtime,
        "external scanner runtime unavailable"
    );
    err(crate::scan_runtime::unavailable_external_scanner_message(runtime))
}

fn coverage_failures(
    external: &[ScannerFailure],
    unavailable: &[ScannerFailure],
) -> Vec<ScannerFailure> {
    external
        .iter()
        .chain(unavailable)
        .map(|failure| ScannerFailure {
            scanner: failure.scanner.clone(),
            error: format!("{} failed", failure.scanner).into(),
        })
        .collect()
}

fn ensure_content_coverage(
    plan: &ContentScannerPlan,
    external: &scanner::ScannerFanoutResult,
) -> Result<(), crate::WorkerError> {
    let failures = coverage_failures(&external.errors, &plan.unavailable);
    let uncovered = uncovered_gating_finding_types(&plan.scanners, &failures);
    if !uncovered.is_empty() {
        let names: Vec<&'static str> = uncovered.iter().map(|kind| kind.as_str()).collect();
        observability::span::set_active_span_attributes([(
            "scan.content.uncovered_finding_types",
            serde_json::Value::from(names.join(",")),
        )]);
        return err(format!(
            "content scanner(s) failed or were unavailable, dropping gating coverage for {}: {}",
            names.join(", "),
            failures.iter().map(|failure| failure.scanner.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    if !external.attempted.is_empty() && external.errors.len() == external.attempted.len() {
        return err(format!(
            "all {} content scanner(s) failed: {}",
            external.attempted.len(),
            external
                .errors
                .iter()
                .map(|failure| failure.scanner.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(())
}

async fn run_external_scanners(
    runtime: &ScannerRuntime,
    plan: &ContentScannerPlan,
    digest: &str,
    path: &std::path::Path,
) -> Result<Vec<NormalizedFinding>, crate::WorkerError> {
    let target = ContentScanTarget::from_path(path);
    let ctx = RunCtx::new(std::sync::Arc::clone(&runtime.options));
    let external = run_content_scanners(&runtime.scanners, &target, &ctx).await;
    for failure in &external.errors {
        observability::span::add_span_event(
            "scan.external_scanner_failed",
            &[("scan.scanner", serde_json::Value::from(failure.scanner.clone()))],
        );
        tracing::warn!(
            scanner = %failure.scanner,
            digest,
            error = %failure.error,
            "content scanner failed; continuing with remaining scanners"
        );
    }
    ensure_content_coverage(plan, &external)?;
    Ok(external.findings)
}

/// Scan one stored payload (`scanStoredBytes`).
pub async fn scan_stored_bytes(mut input: StoredByteScanInput<'_>) -> ScanResult {
    let StoredByteScanInput {
        digest,
        scanner_runtime,
        scanned_blob_digests,
        allow_missing,
        env,
        blob_store: store,
    } = &mut input;

    let digest: &str = digest;
    let store: &BlobByteStore = store.as_ref();
    if scanned_blob_digests.contains(digest) {
        return Ok(StoredByteScanResult {
            available: true,
            scanned_payload: false,
            findings: Vec::new(),
        });
    }
    scanned_blob_digests.insert(digest.to_owned());
    let _guard = tracing::info_span!("scan.bytes", "artifact.digest" = digest).entered();
    let max_bytes = env.scanner.max_bytes;
    if !verify_blob(store, digest, *allow_missing, max_bytes).await? {
        return Ok(StoredByteScanResult::default());
    }

    // Availability is probed only once at startup (resolve_scanners), so an
    // unavailable content scanner never runs and never shows up in the
    // run_content_scanners error list below. Treating only RUNTIME failures as
    // coverage loss would silently drop gating coverage for the whole process
    // lifetime (ClamAV unavailable at boot while Grype runs: enforce-mode would
    // serve artifacts with zero malware scanning). Collect unavailable content
    // scanners here so the coverage gate fails closed on them too.
    let plan = ContentScannerPlan::from_runtime(scanner_runtime);
    observability::span::set_active_span_attributes([(
        "scan.content.scanners",
        serde_json::Value::from(plan.available_ids.join(",")),
    )]);
    ensure_external_runtime(scanner_runtime)?;
    let (_scratch, payload_path) = prepare_payload_path(env, digest, plan.should_run())?;

    let consumer_entries = stream_consumers_for(&scanner_runtime.scanners);
    let mut consumers: Vec<Box<dyn scanner::ScannerStreamConsumer>> =
        consumer_entries.into_iter().map(|entry| entry.consumer).collect();
    let stream_findings =
        scan_stored_byte_stream(store, digest, &mut consumers, payload_path.as_deref(), max_bytes)
            .await?;
    let mut findings = stream_findings;
    observability::span::set_active_span_attributes([(
        "scan.stream.findings",
        serde_json::Value::from(findings.len()),
    )]);

    if plan.should_run() {
        let Some(path) = payload_path.as_ref() else {
            return err("content scanners requested but no temp payload path was prepared");
        };
        findings.extend(run_external_scanners(scanner_runtime, &plan, digest, path).await?);
        observability::span::set_active_span_attributes([(
            "scan.content.findings",
            serde_json::Value::from(findings.len()),
        )]);
    }

    Ok(StoredByteScanResult { available: true, scanned_payload: true, findings })
}
