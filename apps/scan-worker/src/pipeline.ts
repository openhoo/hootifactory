import { createAsyncLimiter, mapWithBoundedConcurrency } from "@hootifactory/core";
import { and, artifacts, db, eq, packages, packageVersions, repositories } from "@hootifactory/db";
import {
  addSpanEvent,
  logger,
  setActiveSpanAttributes,
  withLogAttributes,
  withSpan,
} from "@hootifactory/observability";
import { type RegistryPlugin, registryPlugins } from "@hootifactory/registry";
import { loadContentAddressableManifestRaw } from "@hootifactory/registry-platform/content";
import type { NormalizedFinding } from "@hootifactory/scan-core";
import { runDependencyScanners, type ScannerRuntime } from "@hootifactory/scanner";
import { type BlobByteStore, scanStoredBytes } from "./scan-bytes";
import { collectPackageDependencies } from "./scan-dependencies";
import { dedupeFindings } from "./scan-policy";
import { applyPolicyDecision, markSkippedClean, persistScanResult } from "./scan-results";
import { scannerRuntimeFromEnv } from "./scan-runtime";

export { recordScanFailure } from "./scan-results";
export { scannerRuntimeFromEnv } from "./scan-runtime";

const MANIFEST_REFERENCE_SCAN_CONCURRENCY = 3;
const MAX_MANIFEST_GRAPH_MANIFESTS = 256;
const MAX_MANIFEST_GRAPH_DEPTH = 32;
const MAX_MANIFEST_GRAPH_REFERENCES = 4096;
const MAX_MANIFEST_GRAPH_BLOB_SCANS = 1024;

/**
 * Backend + collaborator seams for the scan pipeline. Every field defaults to the
 * real implementation (the `@hootifactory/db` `db` / `@hootifactory/storage`
 * `blobStore`, the registry-plugin lookup, the CAS manifest loader, and the
 * worker's own scan-bytes/scan-dependencies/scan-results collaborators), so
 * production behavior is unchanged. Tests inject fakes so the orchestration never
 * opens a real connection — and, just as importantly, without process-global
 * `mock.module`, which leaks across the package's parallel test files.
 */
export interface ScanPipelineDeps {
  db?: typeof db;
  blobStore?: BlobByteStore;
  lookupRegistryPlugin?: (moduleId: string) => RegistryPlugin | undefined;
  loadContentAddressableManifestRaw?: typeof loadContentAddressableManifestRaw;
  scanStoredBytes?: typeof scanStoredBytes;
  collectPackageDependencies?: typeof collectPackageDependencies;
  persistScanResult?: typeof persistScanResult;
  applyPolicyDecision?: typeof applyPolicyDecision;
  markSkippedClean?: typeof markSkippedClean;
}

/** Run the scan pipeline for one artifact and apply the policy decision. */
export async function processScan(
  artifactId: string,
  scannerRuntime: ScannerRuntime = scannerRuntimeFromEnv(),
  deps: ScanPipelineDeps = {},
): Promise<void> {
  await withLogAttributes({ "artifact.id": artifactId }, async () => {
    await withSpan("scan.process_artifact", { "artifact.id": artifactId }, async () => {
      await processScanInner(artifactId, scannerRuntime, deps);
    });
  });
}

interface ScanContext {
  art: typeof artifacts.$inferSelect;
  repo: typeof repositories.$inferSelect;
  module: RegistryPlugin;
}

/** Load and validate the artifact + repository, recording span/log state. */
async function loadScanContext(
  artifactId: string,
  dbClient: typeof db,
  lookupRegistryPlugin: (moduleId: string) => RegistryPlugin | undefined,
): Promise<ScanContext | null> {
  const [art] = await withSpan("scan.load_artifact", { "artifact.id": artifactId }, () =>
    dbClient.select().from(artifacts).where(eq(artifacts.id, artifactId)).limit(1),
  );
  if (!art) {
    addSpanEvent("scan.artifact_missing", { "artifact.id": artifactId });
    logger.warn("scan artifact missing", { artifactId });
    return null;
  }
  setActiveSpanAttributes({
    "artifact.digest": art.digest,
    "artifact.name": art.name ?? "",
    "artifact.version": art.version ?? "",
  });
  const [repo] = await withSpan(
    "scan.load_repository",
    { "registry.repository.id": art.repositoryId },
    () =>
      dbClient.select().from(repositories).where(eq(repositories.id, art.repositoryId)).limit(1),
  );
  if (!repo) {
    addSpanEvent("scan.repository_missing", { "registry.repository.id": art.repositoryId });
    logger.warn("scan repository missing", { artifactId, repositoryId: art.repositoryId });
    return null;
  }
  setActiveSpanAttributes({
    "registry.module.id": repo.moduleId,
    "registry.repository.id": repo.id,
    "registry.repository.name": repo.name,
  });
  const module = lookupRegistryPlugin(repo.moduleId);
  if (!module) {
    addSpanEvent("scan.registry_module_missing", { "registry.module.id": repo.moduleId });
    throw new Error(`registry module is not registered: ${repo.moduleId}`);
  }
  logger.info("scan artifact started", {
    artifactId: art.id,
    digest: art.digest,
    repo: repo.name,
    moduleId: repo.moduleId,
  });
  return { art, repo, module };
}

/** The optional per-module manifest-graph config driving CAS traversal scans. */
type ManifestGraphConfig = NonNullable<
  NonNullable<RegistryPlugin["scan"]>["contentAddressableManifestGraph"]
>;

/** Bounded-concurrency gate: serializes work to a fixed concurrency budget. */
type AsyncLimiter = <T>(fn: () => Promise<T>) => Promise<T>;

/**
 * Everything the manifest-graph traversal and byte scans need from
 * processScanInner, passed explicitly instead of captured from nested closure
 * scope so the traversal stays readable and mockable in isolation.
 */
interface ManifestGraphScanContext {
  repoId: string;
  manifestGraph: ManifestGraphConfig | undefined;
  loadManifestRaw: typeof loadContentAddressableManifestRaw;
  scanReferencedBytes: AsyncLimiter;
  scanReferencedManifests: AsyncLimiter;
  scanBytes: typeof scanStoredBytes;
  scannerRuntime: ScannerRuntime;
  scannedBlobDigests: Set<string>;
  blobStore: BlobByteStore | undefined;
  /** Append findings discovered while scanning referenced payloads. */
  pushFindings(findings: NormalizedFinding[]): void;
  /** Record that at least one real payload was actually scanned. */
  onScannedPayload(): void;
}

/** Scan one stored payload (the artifact bytes or a referenced CAS blob). */
async function scanArtifactBytes(
  ctx: ManifestGraphScanContext,
  digest: string,
  opts: { allowMissing?: boolean } = {},
): Promise<boolean> {
  const result = await ctx.scanBytes({
    digest,
    scannerRuntime: ctx.scannerRuntime,
    scannedBlobDigests: ctx.scannedBlobDigests,
    allowMissing: opts.allowMissing,
    blobStore: ctx.blobStore,
  });
  ctx.pushFindings(result.findings);
  if (result.scannedPayload) ctx.onScannedPayload();
  return result.available;
}

/**
 * Breadth-first traversal of the content-addressable manifest graph rooted at
 * `digest`: scans every referenced blob payload under bounded concurrency and
 * enforces the graph budgets fail-closed. Returns the reference count, or null
 * when no graph is configured or the root manifest itself is missing.
 */
async function scanContentAddressableManifestReferences(
  ctx: ManifestGraphScanContext,
  digest: string,
): Promise<number | null> {
  const graph = ctx.manifestGraph;
  if (!graph) return null;
  const references = graph.references;
  const seen = new Set<string>();
  const queue: Array<{ digest: string; depth: number }> = [{ digest, depth: 0 }];
  let next = 0;
  let rootFound = false;
  let referenceCount = 0;
  let blobScanCount = 0;
  let budgetExceeded = false;

  async function scanQueuedManifest(manifestDigest: string, depth: number): Promise<void> {
    return withSpan("scan.manifest_graph", { "artifact.digest": manifestDigest }, async (span) => {
      if (budgetExceeded) {
        span.setAttribute("scan.manifest_graph.budget_exceeded", true);
        return;
      }
      if (seen.has(manifestDigest)) {
        span.setAttribute("scan.manifest_graph.seen", true);
        return;
      }
      if (seen.size >= MAX_MANIFEST_GRAPH_MANIFESTS || depth > MAX_MANIFEST_GRAPH_DEPTH) {
        budgetExceeded = true;
        span.setAttributes({
          "scan.manifest_graph.budget_exceeded": true,
          "scan.manifest_graph.depth": depth,
          "scan.manifest_graph.unique_count": seen.size,
        });
        return;
      }
      seen.add(manifestDigest);
      const manifest = await ctx.loadManifestRaw({
        repositoryId: ctx.repoId,
        digest: manifestDigest,
      });
      if (!manifest) {
        span.setAttribute("scan.manifest_graph.found", false);
        // A referenced child manifest that vanished from the content store
        // means part of the declared manifest graph can never be scanned.
        // Fail the scan instead of silently treating the branch as empty —
        // otherwise a sibling branch's scannable blob lets the root scan
        // persist a clean verdict over an incomplete graph. A missing ROOT
        // keeps the legacy handling below (null → skip/no-payload path).
        if (manifestDigest !== digest) {
          throw new Error(
            `referenced manifest ${manifestDigest} is missing from the content store`,
          );
        }
        return;
      }
      if (manifestDigest === digest) rootFound = true;
      span.setAttribute("scan.manifest_graph.found", true);
      const refs = references(manifest.raw);
      span.setAttributes({
        "scan.manifest_graph.blob_refs": refs.blobs.length,
        "scan.manifest_graph.manifest_refs": refs.manifests.length,
      });
      referenceCount += refs.blobs.length + refs.manifests.length;
      if (referenceCount > MAX_MANIFEST_GRAPH_REFERENCES) {
        budgetExceeded = true;
        span.setAttribute("scan.manifest_graph.budget_exceeded", true);
        return;
      }
      const remainingBlobBudget = MAX_MANIFEST_GRAPH_BLOB_SCANS - blobScanCount;
      const blobRefs = remainingBlobBudget > 0 ? refs.blobs.slice(0, remainingBlobBudget) : [];
      blobScanCount += blobRefs.length;
      if (blobRefs.length < refs.blobs.length) {
        budgetExceeded = true;
        span.setAttribute("scan.manifest_graph.budget_exceeded", true);
      }
      await mapWithBoundedConcurrency(blobRefs, MANIFEST_REFERENCE_SCAN_CONCURRENCY, (blobDigest) =>
        ctx.scanReferencedBytes(() => scanArtifactBytes(ctx, blobDigest)),
      );
      if (budgetExceeded) return;
      for (const childDigest of refs.manifests) {
        if (!seen.has(childDigest)) queue.push({ digest: childDigest, depth: depth + 1 });
      }
      span.setAttribute("scan.manifest_graph.reference_count", referenceCount);
    });
  }

  // Settle ALL traversal loops before failing: a rejected manifest/blob scan
  // must not abandon sibling worker loops mid-flight — their scanner
  // subprocesses and temp-file work would keep running untracked while
  // processScan reports failure and the outbox schedules a retry over them.
  // Capture the first error, stop scheduling NEW manifests, drain whatever is
  // in flight, then rethrow so the run still fails closed.
  let firstTraversalError: unknown = null;
  await Promise.all(
    Array.from({ length: MANIFEST_REFERENCE_SCAN_CONCURRENCY }, async () => {
      while (next < queue.length && firstTraversalError === null) {
        const index = next;
        next += 1;
        const item = queue[index];
        if (!item) continue;
        try {
          await ctx.scanReferencedManifests(() => scanQueuedManifest(item.digest, item.depth));
        } catch (err) {
          firstTraversalError ??= err;
        }
      }
    }),
  );
  if (firstTraversalError !== null) throw firstTraversalError;

  if (!rootFound) return null;
  return withSpan(
    "scan.manifest_reference_summary",
    { "artifact.digest": digest },
    async (span) => {
      if (seen.has(digest)) {
        span.setAttribute("scan.manifest_graph.unique_count", seen.size);
      }
      span.setAttribute("scan.manifest_graph.reference_count", referenceCount);
      span.setAttribute("scan.manifest_graph.blob_scan_count", blobScanCount);
      span.setAttribute("scan.manifest_graph.budget_exceeded", budgetExceeded);
      if (budgetExceeded) {
        // Fail closed: exceeding a traversal limit means some referenced
        // payloads were never scanned, so this is a scan coverage failure,
        // not a policy-input finding — an enforce policy that ignores 'high'
        // severity would otherwise wave a partially scanned graph through as
        // clean. Throwing routes the artifact into recordScanFailure /
        // markFailed instead of a successful policy decision.
        throw new Error(
          `OCI manifest graph scan budget exceeded for ${digest}: ` +
            `${seen.size} unique manifests, ${referenceCount} references, ` +
            `${blobScanCount} blob scans (limits: manifests=${MAX_MANIFEST_GRAPH_MANIFESTS}, ` +
            `depth=${MAX_MANIFEST_GRAPH_DEPTH}, references=${MAX_MANIFEST_GRAPH_REFERENCES}, ` +
            `blobScans=${MAX_MANIFEST_GRAPH_BLOB_SCANS})`,
        );
      }
      return referenceCount;
    },
  );
}

/** True when this artifact's package version was soft-deleted (skip signal). */
async function isDeletedPackageVersion(
  dbClient: typeof db,
  repositoryId: string,
  artifactName: string | null,
  artifactVersion: string | null,
): Promise<boolean> {
  if (!artifactName || !artifactVersion) return false;
  const [version] = await dbClient
    .select({ deletedAt: packageVersions.deletedAt })
    .from(packages)
    .innerJoin(packageVersions, eq(packageVersions.packageId, packages.id))
    .where(
      and(
        eq(packages.repositoryId, repositoryId),
        eq(packages.name, artifactName),
        eq(packageVersions.version, artifactVersion),
      ),
    )
    .limit(1);
  return version?.deletedAt != null;
}

async function processScanInner(
  artifactId: string,
  scannerRuntime: ScannerRuntime,
  pipelineDeps: ScanPipelineDeps,
): Promise<void> {
  const dbClient = pipelineDeps.db ?? db;
  const store = pipelineDeps.blobStore;
  const lookupRegistryPlugin =
    pipelineDeps.lookupRegistryPlugin ?? ((moduleId) => registryPlugins.lookup(moduleId));
  const loadManifestRaw =
    pipelineDeps.loadContentAddressableManifestRaw ?? loadContentAddressableManifestRaw;
  const collectDeps = pipelineDeps.collectPackageDependencies ?? collectPackageDependencies;
  const persist = pipelineDeps.persistScanResult ?? persistScanResult;
  const applyPolicy = pipelineDeps.applyPolicyDecision ?? applyPolicyDecision;
  const markSkipped = pipelineDeps.markSkippedClean ?? markSkippedClean;

  const context = await loadScanContext(artifactId, dbClient, lookupRegistryPlugin);
  if (!context) return;
  const { art, repo, module } = context;
  const artName = art.name;
  const artVersion = art.version;
  const repoId = repo.id;

  const { deps, osvEcosystem, purlType } = await collectDeps({
    repositoryId: repo.id,
    module,
    artifactName: art.name,
    artifactVersion: art.version,
    db: pipelineDeps.db,
  });

  const found: NormalizedFinding[] = [];
  const scannedBlobDigests = new Set<string>();
  const scanReferencedBytes = createAsyncLimiter(MANIFEST_REFERENCE_SCAN_CONCURRENCY);
  const scanReferencedManifests = createAsyncLimiter(MANIFEST_REFERENCE_SCAN_CONCURRENCY);
  const manifestGraph = module.scan?.contentAddressableManifestGraph;

  let scannedBytePayload = false;
  const graphScanContext: ManifestGraphScanContext = {
    repoId,
    scanBytes: pipelineDeps.scanStoredBytes ?? scanStoredBytes,
    manifestGraph,
    loadManifestRaw,
    scanReferencedBytes,
    scanReferencedManifests,
    scannerRuntime,
    scannedBlobDigests,
    blobStore: store,
    pushFindings: (findings) => {
      found.push(...findings);
    },
    onScannedPayload: () => {
      scannedBytePayload = true;
    },
  };

  const scansManifestGraph = Boolean(manifestGraph);
  const scannedDirectBytes = await scanArtifactBytes(graphScanContext, art.digest, {
    allowMissing: scansManifestGraph,
  });
  let scannedManifestGraph = false;
  let manifestReferenceCount = 0;
  if (!scannedDirectBytes && scansManifestGraph) {
    const refs = await scanContentAddressableManifestReferences(graphScanContext, art.digest);
    scannedManifestGraph = refs !== null;
    manifestReferenceCount = refs ?? 0;
  }
  if (!scannedBytePayload && Object.keys(deps).length === 0 && found.length === 0) {
    if (await isDeletedPackageVersion(dbClient, repoId, artName, artVersion)) {
      await markSkipped(art, "package_version_deleted", dbClient);
      return;
    }
    if (scannedManifestGraph && manifestReferenceCount === 0) {
      await markSkipped(
        art,
        manifestGraph?.noPayloadReason ?? "manifest_graph_no_scannable_payload",
        dbClient,
      );
      return;
    }
    throw new Error(`no scannable bytes available for artifact ${art.digest}`);
  }
  // Fan the dependency-input scanners (built-in advisory DB + optional OSV) out
  // over the resolved dependency set. Any scanner outage becomes a synthetic
  // finding so enforce-mode policy cannot mistake partial coverage for clean.
  await withSpan(
    "scan.dependencies",
    {
      "scan.dependencies.count": Object.keys(deps).length,
      "scan.osv.ecosystem": osvEcosystem,
    },
    async (span) => {
      const dependencyResult = await runDependencyScanners(
        scannerRuntime.scanners,
        { ecosystem: osvEcosystem, deps, purlType },
        { runtime: scannerRuntime.options },
      );
      found.push(...dependencyResult.findings);
      span.setAttribute("scan.findings.count", dependencyResult.findings.length);
      for (const { scanner, error } of dependencyResult.errors) {
        span.setAttribute("scan.dependencies.failed", true);
        addSpanEvent("scan.dependency_scanner_failed", { "scan.scanner": scanner });
        logger.warn("dependency scanner failed; recording coverage finding", {
          scanner,
          osvEcosystem,
          error,
        });
      }
      if (dependencyResult.errors.length > 0) {
        found.push(
          dependencyScannerCoverageFinding({
            artifactName: artName,
            artifactVersion: artVersion,
            ecosystem: osvEcosystem,
            purlType,
            failedScanners: dependencyResult.errors.map(({ scanner }) => scanner),
          }),
        );
      }
    },
  );

  const results = dedupeFindings(found);
  setActiveSpanAttributes({ "scan.findings.count": results.length });

  await persist(
    art,
    results,
    scannerRuntime.scanners
      .filter((scanner) => scanner.available)
      .map((scanner) => scanner.plugin.id),
    dbClient,
  );
  await applyPolicy(art, repo, results, dbClient);
}

function dependencyScannerCoverageFinding(input: {
  artifactName: string | null;
  artifactVersion: string | null;
  ecosystem: string;
  purlType?: string;
  failedScanners: string[];
}): NormalizedFinding {
  return {
    type: "vuln",
    severity: "critical",
    title: "Dependency scanner coverage incomplete",
    description:
      "One or more dependency scanners failed, so dependency vulnerability policy coverage is incomplete.",
    packageName: input.artifactName ?? undefined,
    packageVersion: input.artifactVersion ?? undefined,
    data: {
      ecosystem: input.ecosystem,
      purlType: input.purlType ?? null,
      failedScanners: input.failedScanners,
    },
  };
}
