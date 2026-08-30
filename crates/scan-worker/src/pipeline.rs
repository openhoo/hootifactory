//! Scan pipeline orchestration — port of `apps/scan-worker/src/pipeline.ts` +
//! the CAS manifest-graph traversal (`scanContentAddressableManifestReferences`).
//!
//! Fan-out by input kind tolerating per-scanner failure; fail-closed when ALL
//! covering scanners for a gating finding type failed; budgets on the CAS
//! manifest-graph traversal are enforced exactly like the TS constants.

use std::collections::{HashSet, VecDeque};

use futures::StreamExt;
use std::sync::Arc;

use registry::{RegistryPlugin, RegistryPluginRegistry};
use scan_core::{FindingType, NormalizedFinding, Severity};
use scanner::{DependencyScanTarget, RunCtx, ScannerRuntime, run_dependency_scanners};

/// Bounded-concurrency budget for scanning one manifest's referenced blobs
/// (`MANIFEST_REFERENCE_SCAN_CONCURRENCY`).
pub const MANIFEST_REFERENCE_SCAN_CONCURRENCY: usize = 3;
/// Traversal budgets (`MAX_MANIFEST_GRAPH_*`) — exceeding any fails closed.
pub const MAX_MANIFEST_GRAPH_MANIFESTS: usize = 256;
pub const MAX_MANIFEST_GRAPH_DEPTH: u32 = 32;
pub const MAX_MANIFEST_GRAPH_REFERENCES: usize = 4096;
pub const MAX_MANIFEST_GRAPH_BLOB_SCANS: usize = 1024;

/// Default skip reason for a fully traversed graph without scannable payload
/// (`manifest_graph_no_scannable_payload`; docker's specific override stays a
/// format concern and is not carried by the Rust SDK seam).
pub const DEFAULT_NO_PAYLOAD_REASON: &str = "manifest_graph_no_scannable_payload";

/// Everything the pipeline needs from the process environment (`ScanPipelineDeps`
/// resolved once at boot instead of per-call seams).
#[derive(Clone)]
pub struct PipelineContext {
    pub db: Db,
    pub blob_store: Arc<dyn storage::BlobStore>,
    pub env: Arc<config::Env>,
    /// Manifest-built plugin registry (`registryPlugins`).
    pub plugins: Arc<RegistryPluginRegistry>,
}

use db::{ArtifactRow, Db};

impl std::fmt::Debug for PipelineContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineContext")
            .field("db", &self.db)
            .field("env", &self.env)
            .finish_non_exhaustive()
    }
}

/// Run the scan pipeline for one artifact and apply the policy decision
/// (`processScan`).
pub async fn process_scan(
    ctx: &PipelineContext,
    artifact_id: uuid::Uuid,
    scanner_runtime: &ScannerRuntime,
) -> Result<(), crate::WorkerError> {
    let _guard =
        tracing::info_span!("scan.process_artifact", "artifact.id" = %artifact_id).entered();
    process_scan_inner(ctx, artifact_id, scanner_runtime).await
}

struct ScanContext {
    art: ArtifactRow,
    repo: db::RepositoryRow,
    module: Arc<dyn RegistryPlugin>,
}

async fn load_artifact(
    ctx: &PipelineContext,
    artifact_id: uuid::Uuid,
) -> Result<Option<ArtifactRow>, crate::WorkerError> {
    let artifact = sqlx::query_as("SELECT * FROM artifacts WHERE id = $1 LIMIT 1")
        .bind(artifact_id)
        .fetch_optional(ctx.db.pool())
        .await
        .map_err(|e| crate::WorkerError(format!("artifact load failed: {e}")))?;
    if artifact.is_none() {
        observability::span::add_span_event(
            "scan.artifact_missing",
            &[("artifact.id", serde_json::Value::from(artifact_id.to_string()))],
        );
        tracing::warn!(artifact_id = %artifact_id, "scan artifact missing");
    }
    Ok(artifact)
}

async fn load_repository(
    ctx: &PipelineContext,
    artifact: &ArtifactRow,
) -> Result<Option<db::RepositoryRow>, crate::WorkerError> {
    let repository = sqlx::query_as("SELECT * FROM repositories WHERE id = $1 LIMIT 1")
        .bind(artifact.repository_id)
        .fetch_optional(ctx.db.pool())
        .await
        .map_err(|e| crate::WorkerError(format!("repository load failed: {e}")))?;
    if repository.is_none() {
        observability::span::add_span_event(
            "scan.repository_missing",
            &[(
                "registry.repository.id",
                serde_json::Value::from(artifact.repository_id.to_string()),
            )],
        );
        tracing::warn!(
            artifact_id = %artifact.id,
            repository_id = %artifact.repository_id,
            "scan repository missing"
        );
    }
    Ok(repository)
}

async fn load_scan_context(
    ctx: &PipelineContext,
    artifact_id: uuid::Uuid,
) -> Result<Option<ScanContext>, crate::WorkerError> {
    let _guard = tracing::info_span!("scan.load_artifact", "artifact.id" = %artifact_id).entered();
    let Some(art) = load_artifact(ctx, artifact_id).await? else { return Ok(None) };
    observability::span::set_active_span_attributes([
        ("artifact.digest", serde_json::Value::from(art.digest.clone())),
        ("artifact.name", serde_json::Value::from(art.name.clone().unwrap_or_default())),
        ("artifact.version", serde_json::Value::from(art.version.clone().unwrap_or_default())),
    ]);

    let Some(repo) = load_repository(ctx, &art).await? else { return Ok(None) };
    observability::span::set_active_span_attributes([
        ("registry.module.id", serde_json::Value::from(repo.module_id.clone())),
        ("registry.repository.id", serde_json::Value::from(repo.id.to_string())),
        ("registry.repository.name", serde_json::Value::from(repo.name.clone())),
    ]);
    let module = ctx.plugins.lookup(&repo.module_id).ok_or_else(|| {
        crate::WorkerError(format!("registry module is not registered: {}", repo.module_id))
    })?;
    tracing::info!(
        artifact_id = %art.id,
        digest = %art.digest,
        repo = %repo.name,
        module_id = %repo.module_id,
        "scan artifact started"
    );
    Ok(Some(ScanContext { art, repo, module }))
}

/// Whether this artifact's package version was soft-deleted (skip signal).
async fn is_deleted_package_version(
    ctx: &PipelineContext,
    repository_id: uuid::Uuid,
    name: Option<&str>,
    version: Option<&str>,
) -> Result<bool, crate::WorkerError> {
    let (Some(name), Some(version)) = (name, version) else { return Ok(false) };
    let row: Option<(Option<chrono::DateTime<chrono::Utc>>,)> = sqlx::query_as(
        "SELECT pv.deleted_at FROM packages p \
         INNER JOIN package_versions pv ON pv.package_id = p.id \
         WHERE p.repository_id = $1 AND p.name = $2 AND pv.version = $3 LIMIT 1",
    )
    .bind(repository_id)
    .bind(name)
    .bind(version)
    .fetch_optional(ctx.db.pool())
    .await
    .map_err(|e| crate::WorkerError(format!("version deleted check failed: {e}")))?;
    Ok(row.and_then(|(deleted_at,)| deleted_at).is_some())
}

fn blank_finding() -> NormalizedFinding {
    NormalizedFinding {
        r#type: FindingType::Vuln,
        vuln_id: None,
        aliases: None,
        purl: None,
        package_name: None,
        package_version: None,
        severity: Severity::Unknown,
        cvss_score: None,
        fixed_version: None,
        title: None,
        description: None,
        data: None,
    }
}

fn dependency_scanner_coverage_finding(
    artifact_name: Option<&str>,
    artifact_version: Option<&str>,
    ecosystem: &str,
    purl_type: Option<&str>,
    failed_scanners: Vec<String>,
) -> NormalizedFinding {
    NormalizedFinding {
        r#type: FindingType::Vuln,
        severity: Severity::Critical,
        title: Some("Dependency scanner coverage incomplete".to_owned()),
        description: Some(
            "One or more dependency scanners failed, so dependency vulnerability policy coverage \
             is incomplete."
                .to_owned(),
        ),
        package_name: artifact_name.map(str::to_owned),
        package_version: artifact_version.map(str::to_owned),
        data: Some(serde_json::json!({
            "ecosystem": ecosystem,
            "purlType": purl_type,
            "failedScanners": failed_scanners,
        })),
        ..blank_finding()
    }
}

/// Mutable scan outcomes shared across the bounded-concurrency blob scans
/// (TS kept these in one closure scope; the mutex preserves that sharing
/// under `buffer_unordered`).
#[derive(Default)]
struct SharedScanState {
    scanned_blob_digests: HashSet<String>,
    findings: Vec<NormalizedFinding>,
    scanned_byte_payload: bool,
}

/// Immutable per-scan inputs + shared outputs (`ManifestGraphScanContext`).
struct GraphScanState<'a> {
    content_addressable: bool,
    repo_id: uuid::Uuid,
    shared: std::sync::Mutex<SharedScanState>,
    /// Scratch inputs for byte scans.
    runtime: &'a ScannerRuntime,
    env: &'a config::Env,
    store: &'a Arc<dyn storage::BlobStore>,
}

/// Scan one stored payload (`scanArtifactBytes`). Returns `available`.
async fn scan_artifact_bytes(
    _ctx: &PipelineContext,
    state: &GraphScanState<'_>,
    digest: &str,
    allow_missing: bool,
) -> Result<bool, crate::WorkerError> {
    // Cross-call dedupe lives in the shared set; scan_stored_bytes gets a
    // fresh per-call set because this caller already owns dedupe.
    if !state
        .shared
        .lock()
        .map(|mut s| s.scanned_blob_digests.insert(digest.to_owned()))
        .unwrap_or(false)
    {
        return Ok(true);
    }
    let mut local_digests = HashSet::new();
    let result = crate::scan_bytes::scan_stored_bytes(crate::scan_bytes::StoredByteScanInput {
        digest,
        scanner_runtime: state.runtime,
        scanned_blob_digests: &mut local_digests,
        allow_missing,
        env: state.env,
        blob_store: Arc::clone(state.store),
    })
    .await;
    match result {
        Ok(result) => {
            if let Ok(mut shared) = state.shared.lock() {
                shared.findings.extend(result.findings);
                if result.scanned_payload {
                    shared.scanned_byte_payload = true;
                }
            }
            Ok(result.available)
        }
        Err(e) => Err(e),
    }
}

/// Load exact raw manifest bytes for a repo-scoped digest
/// (`loadContentAddressableManifestRaw` via the platform seam).
async fn load_manifest_raw(
    ctx: &PipelineContext,
    repository_id: uuid::Uuid,
    digest: &str,
) -> Result<Option<String>, crate::WorkerError> {
    registry_platform::content::manifest_store::load_content_addressable_manifest_raw(
        &ctx.db,
        repository_id,
        digest,
    )
    .await
    .map_err(|e| crate::WorkerError(format!("manifest raw load failed: {e}")))
}

/// Breadth-first traversal of the content-addressable manifest graph rooted at
/// `digest`: scans every referenced blob payload under bounded concurrency and
/// enforces the graph budgets fail-closed
/// (`scanContentAddressableManifestReferences`).
///
/// Deviation note: the TS implementation drained THREE concurrent queue loops
/// and settled all in-flight work before rethrowing the first error; this
/// sequential drain has identical observable outcomes (same FIFO visit order,
/// same budgets, same first-error failure, no work abandoned mid-flight)
/// because every awaited operation completes before the next starts.
///
/// Returns the reference count, or `None` when the module has no manifest
/// graph configured or the root manifest itself is missing.
async fn scan_manifest_graph_references(
    ctx: &PipelineContext,
    state: &GraphScanState<'_>,
    root_digest: &str,
) -> Result<Option<usize>, crate::WorkerError> {
    // The SDK seam flattened `contentAddressableManifestGraph` into
    // capabilities.content_addressable; that capability flag is what selects
    // modules into CAS traversal scanning.
    if !state.content_addressable {
        return Ok(None);
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, u32)> = VecDeque::from([(root_digest.to_owned(), 0)]);
    let mut root_found = false;
    let mut reference_count = 0_usize;
    let mut blob_scan_count = 0_usize;
    let mut budget_exceeded = false;

    while let Some((manifest_digest, depth)) = queue.pop_front() {
        let _guard =
            tracing::info_span!("scan.manifest_graph", "artifact.digest" = %manifest_digest)
                .entered();
        if budget_exceeded {
            continue;
        }
        if seen.contains(&manifest_digest) {
            continue;
        }
        if seen.len() >= MAX_MANIFEST_GRAPH_MANIFESTS || depth > MAX_MANIFEST_GRAPH_DEPTH {
            budget_exceeded = true;
            continue;
        }
        seen.insert(manifest_digest.clone());
        let Some(raw) = load_manifest_raw(ctx, state.repo_id, &manifest_digest).await? else {
            // A referenced child manifest that vanished from the content store
            // means part of the declared manifest graph can never be scanned.
            // Fail the scan instead of silently treating the branch as empty.
            // A missing ROOT keeps the legacy handling (None → skip path).
            if manifest_digest != root_digest {
                return Err(crate::WorkerError(format!(
                    "referenced manifest {manifest_digest} is missing from the content store"
                )));
            }
            continue;
        };
        if manifest_digest == root_digest {
            root_found = true;
        }
        let refs = crate::manifest_graph::manifest_references(&raw);
        reference_count += refs.blobs.len() + refs.manifests.len();
        if reference_count > MAX_MANIFEST_GRAPH_REFERENCES {
            budget_exceeded = true;
            continue;
        }
        let remaining_blob_budget = MAX_MANIFEST_GRAPH_BLOB_SCANS - blob_scan_count;
        let blob_refs: Vec<String> = if remaining_blob_budget > 0 {
            refs.blobs.iter().take(remaining_blob_budget).cloned().collect()
        } else {
            Vec::new()
        };
        blob_scan_count += blob_refs.len();
        if blob_refs.len() < refs.blobs.len() {
            budget_exceeded = true;
        }
        let results = futures::stream::iter(
            blob_refs.iter().map(|blob_digest| scan_artifact_bytes(ctx, state, blob_digest, false)),
        )
        .buffer_unordered(MANIFEST_REFERENCE_SCAN_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
        for result in results {
            result?;
        }
        if budget_exceeded {
            continue;
        }
        for child_digest in refs.manifests {
            if !seen.contains(&child_digest) {
                queue.push_back((child_digest, depth + 1));
            }
        }
    }

    let _guard = tracing::info_span!("scan.manifest_reference_summary").entered();
    if !root_found {
        return Ok(None);
    }
    if budget_exceeded {
        // Fail closed: exceeding a traversal limit means some referenced
        // payloads were never scanned, so this is a scan coverage failure,
        // not a policy-input finding. Throwing routes the artifact into
        // recordScanFailure / markFailed instead of a clean verdict.
        return Err(crate::WorkerError(format!(
            "OCI manifest graph scan budget exceeded for {root_digest}: {} unique manifests, \
             {reference_count} references, {blob_scan_count} blob scans \
             (limits: manifests={MAX_MANIFEST_GRAPH_MANIFESTS}, depth={MAX_MANIFEST_GRAPH_DEPTH}, \
             references={MAX_MANIFEST_GRAPH_REFERENCES}, blobScans={MAX_MANIFEST_GRAPH_BLOB_SCANS})",
            seen.len(),
        )));
    }
    Ok(Some(reference_count))
}

struct PayloadCoverage {
    scanned_manifest_graph: bool,
    manifest_reference_count: usize,
    dependency_count: usize,
}

async fn finish_empty_payload(
    ctx: &PipelineContext,
    art: &ArtifactRow,
    repo: &db::RepositoryRow,
    state: &GraphScanState<'_>,
    coverage: &PayloadCoverage,
) -> Result<bool, crate::WorkerError> {
    let (scanned_bytes, findings) = state
        .shared
        .lock()
        .map(|scan| (scan.scanned_byte_payload, scan.findings.len()))
        .unwrap_or((false, 0));
    if scanned_bytes || coverage.dependency_count > 0 || findings > 0 {
        return Ok(false);
    }
    if is_deleted_package_version(ctx, repo.id, art.name.as_deref(), art.version.as_deref()).await?
    {
        crate::scan_results::mark_skipped_clean(
            &ctx.db,
            art.id,
            &art.digest,
            "package_version_deleted",
        )
        .await?;
        return Ok(true);
    }
    if coverage.scanned_manifest_graph && coverage.manifest_reference_count == 0 {
        crate::scan_results::mark_skipped_clean(
            &ctx.db,
            art.id,
            &art.digest,
            DEFAULT_NO_PAYLOAD_REASON,
        )
        .await?;
        return Ok(true);
    }
    Err(crate::WorkerError(format!("no scannable bytes available for artifact {}", art.digest)))
}

async fn run_dependency_scan(
    state: &GraphScanState<'_>,
    runtime: &ScannerRuntime,
    art: &ArtifactRow,
    collected: &crate::scan_dependencies::CollectedDependencies,
) -> Result<(), crate::WorkerError> {
    let _guard = tracing::info_span!(
        "scan.dependencies",
        "scan.dependencies.count" = collected.deps.len(),
        "scan.osv.ecosystem" = %collected.osv_ecosystem
    )
    .entered();
    let target = DependencyScanTarget::new(
        collected.osv_ecosystem.clone(),
        collected.deps.iter().map(|(key, value)| (key.clone(), value.clone())),
        collected.purl_type.clone(),
    );
    let run_ctx = RunCtx::new(Arc::clone(&runtime.options));
    let result = run_dependency_scanners(&runtime.scanners, &target, &run_ctx).await;
    state
        .shared
        .lock()
        .map(|mut scan| scan.findings.extend(result.findings))
        .map_err(|_| crate::WorkerError("scan state poisoned".to_owned()))?;
    if result.errors.is_empty() {
        return Ok(());
    }
    tracing::warn!(
        scanners = ?result.errors.iter().map(|error| error.scanner.clone()).collect::<Vec<_>>(),
        osv_ecosystem = %collected.osv_ecosystem,
        "dependency scanner failed; recording coverage finding"
    );
    state
        .shared
        .lock()
        .map_err(|_| crate::WorkerError("scan state poisoned".to_owned()))?
        .findings
        .push(dependency_scanner_coverage_finding(
            art.name.as_deref(),
            art.version.as_deref(),
            &collected.osv_ecosystem,
            collected.purl_type.as_deref(),
            result.errors.into_iter().map(|error| error.scanner).collect(),
        ));
    Ok(())
}

async fn persist_scan_outcome(
    ctx: &PipelineContext,
    runtime: &ScannerRuntime,
    art: &ArtifactRow,
    repo: &db::RepositoryRow,
    state: &GraphScanState<'_>,
) -> Result<(), crate::WorkerError> {
    let findings = crate::scan_policy::dedupe_findings(
        state.shared.lock().map(|mut scan| std::mem::take(&mut scan.findings)).unwrap_or_default(),
    );
    let available: Vec<&str> = runtime
        .scanners
        .iter()
        .filter(|scanner| scanner.available)
        .map(|s| s.plugin.id())
        .collect();
    crate::scan_results::persist_scan_result(&ctx.db, art.id, &art.digest, &findings, &available)
        .await?;
    crate::scan_results::apply_policy_decision(
        &ctx.db,
        art.id,
        &art.digest,
        &repo.name,
        repo.org_id,
        &findings,
    )
    .await
    .map(|_| ())
}

async fn process_scan_inner(
    ctx: &PipelineContext,
    artifact_id: uuid::Uuid,
    scanner_runtime: &ScannerRuntime,
) -> Result<(), crate::WorkerError> {
    let Some(context) = load_scan_context(ctx, artifact_id).await? else {
        return Ok(());
    };
    let ScanContext { art, repo, module } = context;
    let content_addressable = module.capabilities().content_addressable;

    let collected = crate::scan_dependencies::collect_package_dependencies(
        crate::scan_dependencies::DependencyTargetInput {
            repository_id: repo.id,
            module: &module,
            artifact_name: art.name.as_deref(),
            artifact_version: art.version.as_deref(),
            db: ctx.db.clone(),
        },
    )
    .await?;

    let state = GraphScanState {
        content_addressable,
        repo_id: repo.id,
        shared: std::sync::Mutex::new(SharedScanState::default()),
        runtime: scanner_runtime,
        env: &ctx.env,
        store: &ctx.blob_store,
    };

    let scanned_direct_bytes =
        scan_artifact_bytes(ctx, &state, &art.digest, content_addressable).await?;
    let mut scanned_manifest_graph = false;
    let mut manifest_reference_count = 0_usize;
    if !scanned_direct_bytes && content_addressable {
        let refs = scan_manifest_graph_references(ctx, &state, &art.digest).await?;
        scanned_manifest_graph = refs.is_some();
        manifest_reference_count = refs.unwrap_or(0);
    }

    let coverage = PayloadCoverage {
        scanned_manifest_graph,
        manifest_reference_count,
        dependency_count: collected.deps.len(),
    };
    if finish_empty_payload(ctx, &art, &repo, &state, &coverage).await? {
        return Ok(());
    }

    // Fan the dependency-input scanners (built-in advisory DB + optional OSV)
    // out over the resolved dependency set. Any scanner outage becomes a
    // synthetic finding so enforce-mode policy cannot mistake partial coverage
    // for clean.
    run_dependency_scan(&state, scanner_runtime, &art, &collected).await?;
    persist_scan_outcome(ctx, scanner_runtime, &art, &repo, &state).await
}
