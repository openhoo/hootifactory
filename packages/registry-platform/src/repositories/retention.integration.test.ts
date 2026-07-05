import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  and,
  blobRefs,
  blobs,
  db,
  eq,
  inArray,
  isNull,
  organizations,
  packages,
  packageVersions,
  quotas,
  registryAssets,
  repositories,
  retentionPolicies,
} from "@hootifactory/db";
import { computeDigest, type RegistryRequestContext } from "@hootifactory/registry";
import { createTestRegistryContext, createTestResolvedRepo } from "@hootifactory/registry/testing";
import { blobStore } from "@hootifactory/storage";
import { storeBlobWithRef, sweepUnreferencedCasBlobs } from "../content/blobs";
import { applyRetention } from "./retention";
import { applyDueRetentionPolicies } from "./retention-sweep";

// DB+MinIO-backed coverage for applyRetention's CAS/quota reclamation. The only
// e2e is Docker-gated and asserts version-count pruning, not storage-byte
// reclamation or the shared-digest keep-set — a regression there would release a
// blob a surviving version still needs (data loss) or drift quota.

let orgId = "";
let repo = "";
let repo2 = "";
const createdDigests = new Set<string>();

function ctxFor(repoId: string): RegistryRequestContext {
  return createTestRegistryContext({ repo: createTestResolvedRepo({ id: repoId, orgId }) });
}

function randomBytes(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(48));
}

async function seedRepo(name: string, moduleId = "test"): Promise<string> {
  const [r] = await db
    .insert(repositories)
    .values({
      orgId,
      name,
      moduleId,
      mountPath: `${orgId}/${name}`,
      storagePrefix: `${orgId}/${name}`,
    })
    .returning({ id: repositories.id });
  return r!.id;
}

async function seedPackage(repoId: string, name: string): Promise<string> {
  const [p] = await db
    .insert(packages)
    .values({ orgId, repositoryId: repoId, name })
    .returning({ id: packages.id });
  return p!.id;
}

async function seedVersion(
  packageId: string,
  version: string,
  createdAt: Date,
  metadata: Record<string, unknown> = {},
): Promise<string> {
  const [v] = await db
    .insert(packageVersions)
    .values({ orgId, packageId, version, createdAt, metadata })
    .returning({ id: packageVersions.id });
  return v!.id;
}

async function seedAsset(
  repoId: string,
  opts: {
    packageId: string;
    packageVersionId?: string | null;
    digest: string;
    scope: string;
    size: number;
  },
): Promise<void> {
  await db.insert(registryAssets).values({
    orgId,
    repositoryId: repoId,
    packageId: opts.packageId,
    packageVersionId: opts.packageVersionId ?? null,
    digest: opts.digest,
    role: "layer",
    scope: opts.scope,
    sizeBytes: opts.size,
  });
}

async function setUsedArtifacts(n: number): Promise<void> {
  await db
    .update(quotas)
    .set({ usedArtifacts: n })
    .where(and(eq(quotas.orgId, orgId), isNull(quotas.repositoryId)));
}

async function usedStorage(): Promise<number> {
  const [row] = await db
    .select({ used: quotas.usedStorageBytes })
    .from(quotas)
    .where(and(eq(quotas.orgId, orgId), isNull(quotas.repositoryId)))
    .limit(1);
  return row?.used ?? 0;
}

async function usedArtifacts(): Promise<number> {
  const [row] = await db
    .select({ used: quotas.usedArtifacts })
    .from(quotas)
    .where(and(eq(quotas.orgId, orgId), isNull(quotas.repositoryId)))
    .limit(1);
  return row?.used ?? 0;
}

async function repoRefExists(repoId: string, digest: string): Promise<boolean> {
  const [row] = await db
    .select({ id: blobRefs.id })
    .from(blobRefs)
    .where(and(eq(blobRefs.repositoryId, repoId), eq(blobRefs.digest, digest)))
    .limit(1);
  return Boolean(row);
}

async function blobExists(digest: string): Promise<boolean> {
  const [row] = await db
    .select({ digest: blobs.digest })
    .from(blobs)
    .where(eq(blobs.digest, digest))
    .limit(1);
  return Boolean(row);
}

async function blobState(digest: string) {
  const [row] = await db
    .select({ refCount: blobs.refCount, state: blobs.state })
    .from(blobs)
    .where(eq(blobs.digest, digest))
    .limit(1);
  return row ?? null;
}

async function versionDeleted(id: string): Promise<boolean> {
  const [row] = await db
    .select({ deletedAt: packageVersions.deletedAt })
    .from(packageVersions)
    .where(eq(packageVersions.id, id))
    .limit(1);
  return row?.deletedAt != null;
}

async function assetDeleted(repoId: string, digest: string, scope: string): Promise<boolean> {
  const [row] = await db
    .select({ deletedAt: registryAssets.deletedAt })
    .from(registryAssets)
    .where(
      and(
        eq(registryAssets.repositoryId, repoId),
        eq(registryAssets.digest, digest),
        eq(registryAssets.scope, scope),
      ),
    )
    .limit(1);
  return row?.deletedAt != null;
}

beforeAll(async () => {
  const [org] = await db
    .insert(organizations)
    .values({
      slug: `rettest-${crypto.randomUUID().slice(0, 8)}`,
      displayName: "Retention Test Org",
    })
    .returning();
  orgId = org!.id;
  await db.insert(quotas).values({ orgId, maxStorageBytes: null, usedStorageBytes: 0 });
  repo = await seedRepo("ret-repo");
  repo2 = await seedRepo("ret-repo-2");
});

afterAll(async () => {
  if (orgId) await db.delete(organizations).where(eq(organizations.id, orgId));
  const digests = [...createdDigests];
  if (digests.length) {
    await db.delete(blobs).where(inArray(blobs.digest, digests));
    for (const digest of digests) await blobStore.delete(digest).catch(() => {});
  }
});

describe("applyRetention CAS/quota reclamation (DB + MinIO)", () => {
  test("releases and reclaims only digests no surviving version needs", async () => {
    const ctx = ctxFor(repo);
    const sharedData = randomBytes();
    const uniqueData = randomBytes();
    const sharedDigest = computeDigest(sharedData);
    const uniqueDigest = computeDigest(uniqueData);
    createdDigests.add(sharedDigest);
    createdDigests.add(uniqueDigest);
    // storeBlobWithRef creates the blob + repo blob_ref + S3 object + quota charge.
    await storeBlobWithRef(ctx, { data: sharedData, kind: "layer", scope: "shared" });
    await storeBlobWithRef(ctx, { data: uniqueData, kind: "layer", scope: "unique" });
    const uniqueSize = uniqueData.byteLength;

    const pkg = await seedPackage(repo, "pkg-a");
    const base = Date.parse("2026-01-01T00:00:00.000Z");
    const v1 = await seedVersion(pkg, "1.0.0", new Date(base));
    const v2 = await seedVersion(pkg, "2.0.0", new Date(base + 1000));
    const v3 = await seedVersion(pkg, "3.0.0", new Date(base + 2000));
    // v1 and v3 share a digest; v2 has a unique one.
    await seedAsset(repo, {
      packageId: pkg,
      packageVersionId: v1,
      digest: sharedDigest,
      scope: "a@1",
      size: sharedData.byteLength,
    });
    await seedAsset(repo, {
      packageId: pkg,
      packageVersionId: v2,
      digest: uniqueDigest,
      scope: "a@2",
      size: uniqueSize,
    });
    await seedAsset(repo, {
      packageId: pkg,
      packageVersionId: v3,
      digest: sharedDigest,
      scope: "a@3",
      size: sharedData.byteLength,
    });
    await setUsedArtifacts(3);
    const beforeStorage = await usedStorage();

    const pruned = await applyRetention(repo, 1);
    expect(pruned).toBe(2);

    // v3 survives; v1, v2 soft-deleted.
    expect(await versionDeleted(v1)).toBe(true);
    expect(await versionDeleted(v2)).toBe(true);
    expect(await versionDeleted(v3)).toBe(false);

    // Shared digest is kept (surviving v3 asset needs it); unique digest is
    // released and grace-gated before physical reclaim.
    expect(await repoRefExists(repo, sharedDigest)).toBe(true);
    expect(await repoRefExists(repo, uniqueDigest)).toBe(false);
    expect(await blobExists(sharedDigest)).toBe(true);
    expect(await blobState(uniqueDigest)).toMatchObject({
      refCount: 0,
      state: "pending_delete",
    });
    await sweepUnreferencedCasBlobs({ limit: 50, graceMs: 0 });
    expect(await blobExists(uniqueDigest)).toBe(false);

    // Storage decremented by exactly the unique blob's size; artifacts by 2.
    expect(await usedStorage()).toBe(beforeStorage - uniqueSize);
    expect(await usedArtifacts()).toBe(1);
  });

  test("keeps org storage charged when a pruned digest is still referenced by another repo in the org", async () => {
    const data = randomBytes();
    const digest = computeDigest(data);
    createdDigests.add(digest);
    // Charged once for the org via repo; repo2 mounts the same digest (no extra charge).
    await storeBlobWithRef(ctxFor(repo), { data, kind: "layer", scope: "m" });
    await storeBlobWithRef(ctxFor(repo2), { data, kind: "layer", scope: "m" });

    const pkg = await seedPackage(repo, "pkg-b");
    const base = Date.parse("2026-02-01T00:00:00.000Z");
    const v1 = await seedVersion(pkg, "1.0.0", new Date(base));
    const v2 = await seedVersion(pkg, "2.0.0", new Date(base + 1000));
    await seedAsset(repo, {
      packageId: pkg,
      packageVersionId: v1,
      digest,
      scope: "b@1",
      size: data.byteLength,
    });
    // v2 (surviving) references no digest, so the pruned digest has no live keeper in repo.
    await setUsedArtifacts(2);
    const beforeStorage = await usedStorage();

    const pruned = await applyRetention(repo, 1);
    expect(pruned).toBe(1);
    expect(await versionDeleted(v1)).toBe(true);
    expect(await versionDeleted(v2)).toBe(false);

    // repo's ref released, but repo2's ref keeps the blob referenced by the org.
    expect(await repoRefExists(repo, digest)).toBe(false);
    expect(await repoRefExists(repo2, digest)).toBe(true);
    expect(await blobExists(digest)).toBe(true);
    // No storage refund because the org still references the digest.
    expect(await usedStorage()).toBe(beforeStorage);
    expect(await usedArtifacts()).toBe(1);
  });

  test("tombstones unlinked path assets when pruned version metadata is their only keeper", async () => {
    const mavenRepo = await seedRepo("ret-maven-path", "maven");
    const data = randomBytes();
    const digest = computeDigest(data);
    const scope = "com/example/app/1.0.0/app-1.0.0.jar";
    createdDigests.add(digest);
    await storeBlobWithRef(ctxFor(mavenRepo), { data, kind: "maven_file", scope });

    const pkg = await seedPackage(mavenRepo, "com.example:app");
    const base = Date.parse("2026-04-01T00:00:00.000Z");
    const v1 = await seedVersion(pkg, "1.0.0", new Date(base), { binaryDigests: [digest] });
    const v2 = await seedVersion(pkg, "2.0.0", new Date(base + 1000), {});
    await seedAsset(mavenRepo, {
      packageId: pkg,
      packageVersionId: null,
      digest,
      scope,
      size: data.byteLength,
    });
    await setUsedArtifacts(2);
    const beforeStorage = await usedStorage();

    const pruned = await applyRetention(mavenRepo, 1);

    expect(pruned).toBe(1);
    expect(await versionDeleted(v1)).toBe(true);
    expect(await versionDeleted(v2)).toBe(false);
    expect(await assetDeleted(mavenRepo, digest, scope)).toBe(true);
    expect(await repoRefExists(mavenRepo, digest)).toBe(false);
    expect(await usedStorage()).toBe(beforeStorage - data.byteLength);
    expect(await usedArtifacts()).toBe(1);
  });
});

describe("applyDueRetentionPolicies scheduled sweep (DB)", () => {
  test("applies persisted per-repo policies and skips rows the engine cannot run", async () => {
    const repo3 = await seedRepo("ret-repo-3");
    const pkg = await seedPackage(repo3, "pkg-sched");
    const base = Date.parse("2026-03-01T00:00:00.000Z");
    const v1 = await seedVersion(pkg, "1.0.0", new Date(base));
    const v2 = await seedVersion(pkg, "2.0.0", new Date(base + 1000));
    const v3 = await seedVersion(pkg, "3.0.0", new Date(base + 2000));
    await db.insert(retentionPolicies).values([
      // The one row the engine supports: prune repo3 down to its newest version.
      { orgId, repositoryId: repo3, rules: { keepLastN: 1 }, action: "delete" },
      // Unsupported rule shape: counted as skipped, never misapplied.
      { orgId, repositoryId: repo3, rules: { maxAgeDays: 30 }, action: "delete" },
      // Org-wide row (repositoryId null): excluded from the per-repo sweep.
      { orgId, rules: { keepLastN: 1 }, action: "delete" },
    ]);

    const result = await applyDueRetentionPolicies({ limit: 100 });

    // Strict per-repo assertions; the counters are lower-bounded because the
    // sweep reads the whole table and the scratch DB may carry unrelated rows.
    expect(await versionDeleted(v1)).toBe(true);
    expect(await versionDeleted(v2)).toBe(true);
    expect(await versionDeleted(v3)).toBe(false);
    expect(result.policies).toBeGreaterThanOrEqual(2);
    expect(result.applied).toBeGreaterThanOrEqual(1);
    expect(result.skipped).toBeGreaterThanOrEqual(1);
    expect(result.pruned).toBeGreaterThanOrEqual(2);
  });
});
