// Why a hand-rolled Postgres outbox here instead of pg-boss (which the
// mail-worker uses via @hootifactory/queue)? Scanning is a *durable gate on the
// publish path*: the registry upsert writes a scan_outbox row in the SAME
// transaction as the artifact, so a published artifact can never be missing its
// scan intent. This worker then claims rows with FOR UPDATE SKIP LOCKED and owns
// its own retry/backoff, stuck-scan reclaim, and idempotent rescans against that
// table. pg-boss is the right tool for fire-and-forget side effects with no
// publish-transaction coupling (transactional email); it is deliberately NOT
// reused here because its job table is separate from the artifact write and
// would reintroduce the lost-scan window this outbox exists to close.
import { mapWithBoundedConcurrency } from "@hootifactory/core";
import { and, db, eq, scanOutbox, sql } from "@hootifactory/db";
import { logger, withSpan, withTelemetryContext } from "@hootifactory/observability";
import {
  reapExpiredContentUploadSessions,
  sweepUnreferencedCasBlobs,
} from "@hootifactory/registry-platform/content";
import { applyDueRetentionPolicies } from "@hootifactory/registry-platform/repositories";
import { ARTIFACT_STATE, SCAN_OUTBOX_STATUS } from "@hootifactory/scan-core";
import type { ScannerRuntime } from "@hootifactory/scanner";
import { processScan, recordScanFailure } from "./pipeline";
import {
  type ClaimedScanIntent,
  claimedAttemptFilter,
  claimedScanIntentsFromExecute,
} from "./scan-outbox-rows";

/**
 * Default per-artifact scan deadline as a fraction of the reclaim timeout: the
 * deadline must fire BEFORE reclaimStuckScans would steal the row so the timed-out
 * attempt can fail itself cleanly (retry backoff) instead of being flipped
 * underneath while still running.
 */
const DEFAULT_SCAN_DEADLINE_FRACTION = 0.9;
/**
 * Backend seams for the claim/process loop, all defaulting to the real
 * `@hootifactory/db` `db` and `./pipeline` helpers so production behavior is
 * unchanged. Tests inject fakes so no function ever opens a real connection.
 */
export interface ScanLoopDeps {
  db?: typeof db;
  processScan?: typeof processScan;
  recordScanFailure?: typeof recordScanFailure;
  withTelemetryContext?: typeof withTelemetryContext;
}

/** Tunables for the scan-worker claim/process loop and its maintenance sweeps. */
export interface ScanWorkerConfig {
  batchSize: number;
  concurrency: number;
  pollingIntervalSeconds: number;
  maxAttempts: number;
  uploadReaperBatchSize: number;
  uploadReaperIntervalSeconds: number;
  blobGcBatchSize: number;
  blobGcGraceSeconds: number;
  blobGcIntervalSeconds: number;
  scanReclaimIntervalSeconds: number;
  scanReclaimTimeoutSeconds: number;
  /**
   * Hard wall-clock budget for one artifact scan (processClaimedIntent). A hung
   * storage read, database call, plugin promise, or oversized manifest graph must
   * not pin its concurrency slot and heartbeat forever. Defaults to just under the
   * reclaim timeout so a timed-out attempt fails itself (with retry backoff)
   * before reclaimStuckScans flips the row underneath it; set it explicitly (e.g.
   * Number.MAX_SAFE_INTEGER) to disable the deadline.
   */
  scanDeadlineMs?: number;
  retentionApplyBatchSize: number;
  retentionApplyIntervalSeconds: number;
}

/**
 * Claim up to `limit` pending scan_outbox rows in one atomic UPDATE...FOR UPDATE
 * SKIP LOCKED, stamping each with an incremented attempts count that doubles as the
 * optimistic-concurrency token for the terminal write.
 *
 * The retry budget is per publish generation, not lifetime: a pending row whose
 * last_error is NULL has never failed an attempt — fresh inserts and re-publishes
 * both clear last_error, while failures store an error message and reclaims store
 * the reclaim note — so such a row restarts its counter at 1 instead of inheriting
 * the exhausted budget of the generation it superseded. Attempts stay monotonic
 * within a generation, which is all the terminal-write token needs.
 */
export async function claimScanIntents(
  limit: number,
  dbClient: typeof db = db,
): Promise<ClaimedScanIntent[]> {
  const result = await dbClient.execute(sql`
    with claimed as (
      select id
      from scan_outbox
      where status = ${SCAN_OUTBOX_STATUS.pending} and next_attempt_at <= now()
      order by next_attempt_at asc, created_at asc
      limit ${limit}
      for update skip locked
    )
    update scan_outbox so
       set status = ${SCAN_OUTBOX_STATUS.processing},
           attempts = case when so.last_error is null then 1 else so.attempts + 1 end,
           locked_at = now(),
           updated_at = now()
      from claimed
     where so.id = claimed.id
    returning so.id, so.artifact_id as "artifactId", so.attempts, so.telemetry
  `);
  return claimedScanIntentsFromExecute(result);
}

/**
 * Start a periodic heartbeat that refreshes locked_at on the claimed row so
 * reclaimStuckScans does not reclaim a live, long-running scan. Returns a stop
 * function (call to cancel the interval).
 *
 * Uses claimedAttemptFilter: if a reclaim or another worker picks up the row, the
 * filter no longer matches and the heartbeat UPDATE becomes a no-op.
 */
export function startLockHeartbeat(
  intent: ClaimedScanIntent,
  intervalMs: number,
  dbClient: typeof db = db,
): () => void {
  const timer = setInterval(() => {
    dbClient
      .update(scanOutbox)
      .set({ lockedAt: new Date(), updatedAt: new Date() })
      .where(claimedAttemptFilter(intent))
      .execute()
      .catch(() => {
        // Heartbeat failures are benign: if the DB is temporarily unreachable the
        // next tick will retry; if the row was reclaimed, the filter no longer
        // matches and the update is a no-op.
      });
  }, intervalMs);
  return () => clearInterval(timer);
}

// Terminal writes are gated by claimedAttemptFilter (optimistic concurrency): a
// worker finalizes only the exact attempt it claimed. If a re-publish reset the row
// to 'pending' and another worker re-claimed it (advancing attempts), or a reclaim
// moved it out of 'processing', the filter no longer matches, the UPDATE is a no-op,
// and a stale worker cannot clobber the newer attempt or a re-requested rescan.
export async function markSucceeded(
  intent: ClaimedScanIntent,
  dbClient: typeof db = db,
): Promise<void> {
  const finalized = await dbClient
    .update(scanOutbox)
    .set({
      status: SCAN_OUTBOX_STATUS.succeeded,
      lockedAt: null,
      lastError: null,
      updatedAt: new Date(),
    })
    .where(
      and(
        claimedAttemptFilter(intent),
        // A re-publish landing between the verdict write and this acknowledgement
        // resets the artifact to 'pending' while deliberately leaving this
        // 'processing' row untouched (scanOutboxResetGuard). Marking the row
        // 'succeeded' in that window would strand the pending artifact with no
        // pending scan intent, so refuse — and requeue the row below for an
        // immediate rescan of the new generation instead. Clearing last_error on
        // the requeue marks it as a fresh generation for the claim-time budget
        // reset.
        sql`not exists (
          select 1 from artifacts republished
          where republished.id = ${intent.artifactId}
            and republished.state = ${ARTIFACT_STATE.pending}
        )`,
      ),
    )
    .returning({ id: scanOutbox.id });
  if (finalized.length === 0) {
    await dbClient
      .update(scanOutbox)
      .set({
        status: SCAN_OUTBOX_STATUS.pending,
        lockedAt: null,
        lastError: null,
        nextAttemptAt: new Date(),
        updatedAt: new Date(),
      })
      .where(claimedAttemptFilter(intent));
  }
}

export async function markFailed(
  intent: ClaimedScanIntent,
  err: unknown,
  maxAttempts: number,
  dbClient: typeof db = db,
): Promise<void> {
  const error = err instanceof Error ? err.message : String(err);
  const retry = intent.attempts < maxAttempts;
  await dbClient
    .update(scanOutbox)
    .set({
      status: retry ? SCAN_OUTBOX_STATUS.pending : SCAN_OUTBOX_STATUS.failed,
      lockedAt: null,
      // Never store an empty marker: a NULL last_error on a pending row means
      // "fresh publish generation" for the claim-time budget reset.
      lastError: (error || "scan attempt failed").slice(0, 2000),
      nextAttemptAt: new Date(Date.now() + Math.min(60_000, 1_000 * 2 ** intent.attempts)),
      updatedAt: new Date(),
    })
    .where(claimedAttemptFilter(intent));
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Shared maintenance-sweep skeleton: run one sweep under its span, log when it
 * actually did work, and absorb whole-sweep failures so the maintenance
 * scheduler never aborts the loop.
 */
async function runSweep<T extends object>(input: {
  spanName: string;
  attrs: Parameters<typeof withSpan>[1];
  run: () => Promise<T>;
  shouldLog: (result: T) => boolean;
  logMessage: string;
  logFields?: (result: T) => unknown;
  errorMessage: string;
}): Promise<void> {
  try {
    const result = await withSpan(input.spanName, input.attrs, input.run);
    if (input.shouldLog(result)) {
      logger.info(input.logMessage, input.logFields ? input.logFields(result) : result);
    }
  } catch (err) {
    logger.error(input.errorMessage, { error: err });
  }
}

export async function reapExpiredUploads(batchSize: number): Promise<void> {
  return runSweep({
    spanName: "upload_sessions.reap_expired",
    attrs: { "upload_reaper.batch_size": batchSize },
    errorMessage: "expired upload session reaper failed",
    run: () => reapExpiredContentUploadSessions({ limit: batchSize }),
    shouldLog: (result) => result.aborted > 0 || result.cleaned > 0,
    logMessage: "expired upload sessions reaped",
    logFields: (result) => ({ aborted: result.aborted, cleaned: result.cleaned }),
  });
}

export async function sweepBlobs(batchSize: number, graceSeconds: number): Promise<void> {
  return runSweep({
    spanName: "blob_gc.sweep",
    attrs: {
      "blob_gc.batch_size": batchSize,
      "blob_gc.grace_seconds": graceSeconds,
    },
    errorMessage: "unreferenced CAS blob sweeper failed",
    run: () =>
      sweepUnreferencedCasBlobs({
        limit: batchSize,
        graceMs: graceSeconds * 1000,
      }),
    shouldLog: (result) => result.candidates > 0 || result.reclaimed > 0,
    logMessage: "unreferenced CAS blobs swept",
  });
}

/**
 * Apply persisted per-repository retention policies on the maintenance cadence
 * (#323). The sweep itself isolates failures per repository; this wrapper only
 * adds the span + structured logging and absorbs a whole-sweep failure (e.g. the
 * policy query itself) so the maintenance scheduler never aborts the loop.
 */
export async function applyRetentionPolicies(
  batchSize: number,
  sweep: typeof applyDueRetentionPolicies = applyDueRetentionPolicies,
): Promise<void> {
  return runSweep({
    spanName: "retention.apply",
    attrs: { "retention.batch_size": batchSize },
    errorMessage: "scheduled retention sweep failed",
    run: () => sweep({ limit: batchSize }),
    shouldLog: (result) => result.policies > 0,
    logMessage: "scheduled retention sweep completed",
  });
}

export async function reclaimStuckScans(
  timeoutSeconds: number,
  maxAttempts: number,
  dbClient: typeof db = db,
): Promise<void> {
  try {
    const reclaimed = await withSpan(
      "scan.outbox.reclaim_stuck",
      { "scan.reclaim.timeout_seconds": timeoutSeconds },
      () =>
        dbClient
          .update(scanOutbox)
          .set({
            // attempts was already incremented at claim time, so mirror markFailed:
            // exhaust to 'failed' once attempts reach the cap, otherwise retry.
            status: sql`case when ${scanOutbox.attempts} >= ${maxAttempts}
                             then ${SCAN_OUTBOX_STATUS.failed}
                             else ${SCAN_OUTBOX_STATUS.pending} end`,
            lockedAt: null,
            nextAttemptAt: new Date(),
            lastError: "reclaimed: worker stopped while processing",
            updatedAt: new Date(),
          })
          .where(
            and(
              eq(scanOutbox.status, SCAN_OUTBOX_STATUS.processing),
              sql`${scanOutbox.lockedAt} < now() - make_interval(secs => ${timeoutSeconds})`,
            ),
          )
          .returning({ id: scanOutbox.id }),
    );
    if (reclaimed.length > 0) {
      logger.warn("reclaimed stuck scan_outbox rows", {
        reclaimed: reclaimed.length,
        timeoutSeconds,
      });
    }
  } catch (err) {
    logger.error("stuck scan reclaim failed", { error: err });
  }
}

/**
 * A cancellable end-to-end deadline for one artifact scan. Nothing inside the
 * pipeline consumes a signal today, so expiry cannot abort in-flight storage, db,
 * or plugin work; it abandons the wait, fails the attempt through the normal
 * markFailed path (retry backoff, terminal after the budget), and frees the
 * concurrency slot so reclaim and retries proceed instead of hung jobs pinning
 * rows — and their lock heartbeats — forever. Cancel clears the timer when the
 * attempt finishes first.
 */
function scanDeadline(
  deadlineMs: number | undefined,
  intent: ClaimedScanIntent,
): { promise: Promise<never>; cancel: () => void } | undefined {
  if (!deadlineMs || deadlineMs <= 0) return undefined;
  let cancel = () => {};
  const promise = new Promise<never>((_, reject) => {
    const timer = setTimeout(
      () =>
        reject(
          new Error(`scan deadline of ${deadlineMs}ms exceeded for artifact ${intent.artifactId}`),
        ),
      deadlineMs,
    );
    cancel = () => clearTimeout(timer);
  });
  return { promise, cancel };
}

/**
 * Process one claimed intent: run the scan pipeline then finalize the row.
 *
 * The per-artifact span runs inside the telemetry context stamped on the row at
 * publish time (issue #341), so scan.outbox.process parents to the publish trace
 * exactly the way instrumentQueueJob links pg-boss email jobs to their enqueue.
 */
export async function processClaimedIntent(
  intent: ClaimedScanIntent,
  scannerRuntime: ScannerRuntime,
  maxAttempts: number,
  deps: ScanLoopDeps = {},
  heartbeatMs?: number,
  deadlineMs?: number,
): Promise<void> {
  const dbClient = deps.db ?? db;
  const runScan = deps.processScan ?? processScan;
  const recordFailure = deps.recordScanFailure ?? recordScanFailure;
  const restoreTelemetry = deps.withTelemetryContext ?? withTelemetryContext;
  const stopHeartbeat = heartbeatMs ? startLockHeartbeat(intent, heartbeatMs, dbClient) : () => {};
  const deadline = scanDeadline(deadlineMs, intent);
  try {
    return restoreTelemetry(intent.telemetry, () =>
      withSpan(
        "scan.outbox.process",
        {
          "scan.outbox.id": intent.id,
          "artifact.id": intent.artifactId,
          "scan.outbox.attempts": intent.attempts,
        },
        async () => {
          let scanError: unknown = null;
          try {
            const scanning = runScan(intent.artifactId, scannerRuntime);
            await (deadline ? Promise.race([scanning, deadline.promise]) : scanning);
          } catch (err) {
            scanError = err;
            logger.error("scan job failed", {
              artifactId: intent.artifactId,
              attempt: intent.attempts,
              error: err,
            });
            await recordFailure(intent.artifactId, err).catch((recordErr) => {
              logger.error("scan failure recording failed", {
                artifactId: intent.artifactId,
                originalError: err instanceof Error ? err.message : String(err),
                error: recordErr,
              });
            });
          }

          try {
            if (scanError) {
              await markFailed(intent, scanError, maxAttempts, dbClient);
            } else {
              await markSucceeded(intent, dbClient);
            }
          } catch (dbErr) {
            logger.error("failed to finalize scan intent", {
              "scan.outbox.id": intent.id,
              "artifact.id": intent.artifactId,
              error: dbErr,
            });
          }
        },
      ),
    );
  } finally {
    deadline?.cancel();
    stopHeartbeat();
  }
}

/** Run one claim/process cycle: claim a batch and fan it out over the scanners. */
export async function runScanCycle(
  config: ScanWorkerConfig,
  scannerRuntime: ScannerRuntime,
  deps: ScanLoopDeps = {},
): Promise<number> {
  const dbClient = deps.db ?? db;
  try {
    const intents = await withSpan(
      "scan.outbox.claim",
      { "worker.batch_size": config.batchSize },
      () => claimScanIntents(config.batchSize, dbClient),
    );
    if (intents.length === 0) {
      await sleep(config.pollingIntervalSeconds * 1000);
      return 0;
    }
    const heartbeatMs = Math.max(
      10_000,
      Math.min(30_000, (config.scanReclaimTimeoutSeconds * 1000) / 10),
    );
    const deadlineMs =
      config.scanDeadlineMs ??
      Math.round(config.scanReclaimTimeoutSeconds * 1000 * DEFAULT_SCAN_DEADLINE_FRACTION);
    await mapWithBoundedConcurrency(intents, config.concurrency, (intent) =>
      processClaimedIntent(
        intent,
        scannerRuntime,
        config.maxAttempts,
        deps,
        heartbeatMs,
        deadlineMs,
      ),
    );
    return intents.length;
  } catch (err) {
    logger.error("scan cycle failed", { error: err });
    await sleep(config.pollingIntervalSeconds * 1000);
    return 0;
  }
}
