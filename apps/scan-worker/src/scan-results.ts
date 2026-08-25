import {
  and,
  artifacts,
  db,
  eq,
  findings as findingsTable,
  type repositories,
  scans,
  scanOutbox,
  sql,
} from "@hootifactory/db";
import {
  addSpanEvent,
  logger,
  setActiveSpanAttributes,
  withSpan,
} from "@hootifactory/observability";
import {
  ARTIFACT_STATE,
  type NormalizedFinding,
  SCAN_OUTBOX_STATUS,
  SCAN_STATUS,
  SCAN_TYPE,
} from "@hootifactory/scan-core";
import { evaluateScanPolicy, loadPolicy } from "./scan-policy";

/**
 * Database seam for the persistence helpers, defaulting to the real
 * `@hootifactory/db` `db`. Tests inject a fake so no real connection is opened;
 * production call sites omit it and use the real handle.
 */
export type ScanResultsDb = typeof db;

// Shared pg unique-key for the scans table so the success upsert and the
// failure upsert stay byte-for-byte aligned (drift would break idempotency).
const SCAN_CONFLICT_TARGET = [
  scans.artifactId,
  scans.blobDigest,
  scans.scanType,
  scans.scanner,
  scans.scannerVersion,
  scans.dbVersion,
];
const SCAN_DEDUP_FIELDS = {
  scanType: SCAN_TYPE.vulnerability,
  scanner: "hootifactory-heuristic",
  scannerVersion: "1",
  dbVersion: "builtin",
} as const;

/**
 * Statement-level claim fence shared by every durable scan write. A worker may
 * commit results, verdicts, skips, or failure records only while its artifact's
 * scan_outbox row is still 'processing'. If a missed heartbeat let the row be
 * reclaimed and requeued, or a newer attempt already finalized it, this
 * predicate matches nothing and a stale worker's write becomes a no-op instead
 * of clobbering the attempt that now owns the artifact — the same optimistic
 * concurrency the terminal outbox write gets from claimedAttemptFilter,
 * extended to the pipeline's own writes.
 */
function claimStillHeld(artifactId: string) {
  return sql`exists (select 1 from ${scanOutbox} where ${scanOutbox.artifactId} = ${artifactId} and ${scanOutbox.status} = ${SCAN_OUTBOX_STATUS.processing})`;
}

/** Upsert the per-artifact scan row and replace its findings with `results`. */
export async function persistScanResult(
  art: typeof artifacts.$inferSelect,
  results: NormalizedFinding[],
  scannersRun: readonly string[],
  dbClient: ScanResultsDb = db,
): Promise<void> {
  const dedupKey = {
    artifactId: art.id,
    blobDigest: art.digest,
    ...SCAN_DEDUP_FIELDS,
  };
  // Upsert on the per-artifact key so retries replace that artifact's scan
  // result without coupling findings or lifecycle to another artifact that has
  // the same digest. Wrapped in a transaction so the scan row upsert and the
  // findings delete+insert are atomic — a concurrent reclaim re-scan can't
  // observe the intermediate state where the scan row exists but findings are
  // missing or stale.
  await withSpan(
    "scan.persist_result",
    {
      "artifact.id": art.id,
      "artifact.digest": art.digest,
      "scan.findings.count": results.length,
    },
    async () => {
      await dbClient.transaction(async (tx) => {
        const [scan] = await tx
          .insert(scans)
          .values({
            ...dedupKey,
            status: SCAN_STATUS.succeeded,
            startedAt: new Date(),
            finishedAt: new Date(),
            sbomNativeJson: {
              scanners: [...scannersRun],
            },
          })
          // Refresh the full attempt metadata on conflict: pg keeps insert-only
          // values otherwise, so a retry landing on an earlier failed/partial
          // row would keep that attempt's stale startedAt and scanner
          // provenance. setWhere fences the overwrite to an attempt whose
          // outbox claim is still held.
          .onConflictDoUpdate({
            target: SCAN_CONFLICT_TARGET,
            set: {
              status: SCAN_STATUS.succeeded,
              error: null,
              startedAt: new Date(),
              finishedAt: new Date(),
              sbomNativeJson: { scanners: [...scannersRun] },
            },
            setWhere: claimStillHeld(art.id),
          })
          .returning({ id: scans.id });

        const scanId = scan?.id;
        if (scanId) {
          // Idempotent: replace this artifact's findings on (re)scan.
          await withSpan(
            "scan.persist_findings",
            { "scan.id": scanId, "scan.findings.count": results.length },
            async () => {
              await tx.delete(findingsTable).where(eq(findingsTable.artifactId, art.id));
              if (results.length) {
                await tx.insert(findingsTable).values(
                  results.map((f) => ({
                    scanId,
                    artifactId: art.id,
                    type: f.type,
                    vulnId: f.vulnId,
                    aliases: f.aliases,
                    purl: f.purl,
                    packageName: f.packageName,
                    packageVersion: f.packageVersion,
                    severity: f.severity,
                    cvssScore: f.cvssScore,
                    fixedVersion: f.fixedVersion,
                    title: f.title,
                    description: f.description,
                    data: f.data ?? null,
                  })),
                );
              }
            },
          );
        }
      });
    },
  );
}

/** Load the repository policy, evaluate it against `results`, and persist the decision. */
export async function applyPolicyDecision(
  art: typeof artifacts.$inferSelect,
  repo: typeof repositories.$inferSelect,
  results: NormalizedFinding[],
  dbClient: ScanResultsDb = db,
): Promise<void> {
  const policy = await withSpan("scan.load_policy", { "registry.repository.name": repo.name }, () =>
    loadPolicy(repo.orgId, repo.name),
  );
  const policyEvaluation = evaluateScanPolicy(results, policy);

  await dbClient
    .update(artifacts)
    .set({
      state: policyEvaluation.state,
      policyDecision: {
        highest: policyEvaluation.highest,
        findings: results.length,
        mode: policyEvaluation.mode,
        threshold: policyEvaluation.threshold,
        reasons: policyEvaluation.reasons,
      },
    })
    // Claim fence: a stale attempt must not overwrite the verdict of whichever
    // attempt owns the artifact now.
    .where(and(eq(artifacts.id, art.id), claimStillHeld(art.id)));
  setActiveSpanAttributes({
    "scan.policy.mode": policyEvaluation.mode,
    "scan.policy.result": policyEvaluation.state,
    "scan.findings.highest_severity": policyEvaluation.highest,
  });
  logger.info("scan artifact completed", {
    artifactId: art.id,
    digest: art.digest,
    repo: repo.name,
    state: policyEvaluation.state,
    findings: results.length,
    highest: policyEvaluation.highest,
  });
}

/** Mark an artifact clean and skipped (no scannable payload) with the given reason. */
export async function markSkippedClean(
  art: typeof artifacts.$inferSelect,
  reason: string,
  dbClient: ScanResultsDb = db,
): Promise<void> {
  addSpanEvent("scan.skipped", { "scan.skip_reason": reason });
  await dbClient
    .update(artifacts)
    .set({
      state: ARTIFACT_STATE.clean,
      policyDecision: { skipped: reason, findings: 0 },
    })
    // Claim fence: see applyPolicyDecision — skips are verdicts too.
    .where(and(eq(artifacts.id, art.id), claimStillHeld(art.id)));
  logger.info("scan artifact skipped", {
    artifactId: art.id,
    digest: art.digest,
    reason,
  });
}

/**
 * Record a durable failed-scan row for an artifact when processScan throws, so a
 * scan failure is observable (and recoverable on retry) instead of silently
 * leaving the artifact 'pending'.
 */
export async function recordScanFailure(
  artifactId: string,
  err: unknown,
  dbClient: ScanResultsDb = db,
): Promise<void> {
  // One atomic commit: the failed-scan upsert and the artifact failure decision
  // land together or not at all, so a crash between them cannot strand a durable
  // failed scan beside a stale artifact state. Both writes carry the claim
  // fence: once the row left 'processing' (requeued by reclaim, or finalized by
  // a newer attempt), this stale failure record must not clobber the current
  // state.
  await withSpan("scan.record_failure", { "artifact.id": artifactId }, () =>
    dbClient.transaction(async (tx) => {
      const [art] = await tx.select().from(artifacts).where(eq(artifacts.id, artifactId)).limit(1);
      if (!art) return;
      const message = (err instanceof Error ? err.message : String(err)).slice(0, 2000);
      await tx
        .insert(scans)
        .values({
          artifactId: art.id,
          blobDigest: art.digest,
          ...SCAN_DEDUP_FIELDS,
          status: SCAN_STATUS.failed,
          error: message,
          finishedAt: new Date(),
        })
        .onConflictDoUpdate({
          target: SCAN_CONFLICT_TARGET,
          set: { status: SCAN_STATUS.failed, error: message, finishedAt: new Date() },
          setWhere: claimStillHeld(art.id),
        });
      await tx
        .update(artifacts)
        .set({
          policyDecision: {
            scanStatus: SCAN_STATUS.failed,
            error: message,
            failedAt: new Date().toISOString(),
          },
        })
        .where(and(eq(artifacts.id, art.id), claimStillHeld(art.id)));
      logger.warn("scan failure recorded", { artifactId, digest: art.digest, error: message });
    }),
  );
}
