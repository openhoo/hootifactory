import {
  mapWithBoundedConcurrency,
  type RegistryPackageSummaryRow,
  type RegistryRequestContext,
  readBoundedBytes,
  upstreamFetch,
} from "@hootifactory/registry";
import {
  CONDA_MEDIA_TYPE,
  CONDA_PACKAGE_KIND,
  condaBlobScope,
  condaVersionKey,
} from "./conda-publish-lifecycle";
import {
  buildCondaVersionMeta,
  type CondaIndexJson,
  CondaIndexJsonSchema,
  type CondaPackageKind,
  condaPackageKind,
  isValidCondaSubdir,
  parseCondaFilename,
} from "./conda-validation";

const CONDA_PROXY_MIRROR_CONCURRENCY = 4;
/**
 * Upper bound on how many packages a single repodata refresh mirrors. A real
 * channel subdir (e.g. conda-forge `linux-64`) lists hundreds of thousands of
 * packages; without a cap one `repodata.json` fetch would try to download the
 * entire channel. Already-stored versions are skipped before the cap applies,
 * so the window advances across refreshes instead of always covering the same
 * first N entries of the upstream document.
 */
const CONDA_PROXY_MAX_PACKAGES = 500;

/**
 * Upper bound on one upstream `repodata.json` download. An upstream channel
 * index is a remote READ, not an upload: large real subdirs exceed the global
 * upload ceiling (`limits.maxUploadBytes`) many times over, so index reads get
 * their own, larger budget.
 */
const CONDA_PROXY_MAX_REPODATA_BYTES = 512 * 1024 * 1024;

/** Drop a trailing slash so we can join path segments predictably. */
function trimTrailingSlash(base: string): string {
  return base.endsWith("/") ? base.slice(0, -1) : base;
}

/**
 * Mirror a subdir's `repodata.json` from `https://conda.anaconda.org/<channel>`.
 * `subdir` arrives as the proxy package name; `upstreamBase` is the configured
 * upstream channel URL. We fetch the upstream repodata, then download +
 * checksum-verify each referenced package and store it as an immutable version
 * so the local `repodata.json` regenerates with the mirrored entries.
 */
export async function handleCondaProxyIngest(
  subdir: string,
  upstreamBase: string,
  ctx: RegistryRequestContext,
): Promise<boolean> {
  if (!isValidCondaSubdir(subdir)) return false;
  let upstreamHost: string;
  try {
    upstreamHost = new URL(upstreamBase).host;
  } catch {
    return false;
  }

  const base = trimTrailingSlash(upstreamBase);
  const repodataUrl = `${base}/${subdir}/repodata.json`;
  const repodata = await fetchUpstreamRepodata(repodataUrl, upstreamHost, ctx);
  if (!repodata) return false;

  const entries: Array<{
    filename: string;
    kind: CondaPackageKind;
    record: Record<string, unknown>;
  }> = [];
  for (const [filename, record] of Object.entries(repodata.packages)) {
    const kind = condaPackageKind(filename);
    if (kind && isJsonObject(record)) entries.push({ filename, kind, record });
  }
  for (const [filename, record] of Object.entries(repodata.packagesConda)) {
    const kind = condaPackageKind(filename);
    if (kind && isJsonObject(record)) entries.push({ filename, kind, record });
  }
  if (entries.length === 0) return false;

  // Skip versions that are already stored locally and apply the per-refresh
  // cap only to packages that still need mirroring: capping the raw document
  // order instead would mirror the same first N entries on every refresh and
  // never reach anything behind them. Existence is resolved set-based — two
  // queries for the whole repository no matter how many entries the upstream
  // document lists — so a fully-mirrored channel cannot degrade a refresh
  // into one database lookup per entry.
  const storedPackages = await ctx.data.packages.list();
  const liveVersionsByPackageId = new Map<string, Set<string>>();
  for (const [packageId, rows] of await ctx.data.versions.listLiveForPackages(storedPackages)) {
    liveVersionsByPackageId.set(packageId, new Set(rows.map((row) => row.version)));
  }
  const pkgByName = new Map(storedPackages.map((pkg) => [pkg.name, pkg]));

  // Classify every entry against the batch results without per-entry queries.
  // The live-version sets skip stored entries immediately; remaining
  // candidates fall back to the same per-version predicate `mirrorPackage`
  // uses below (it also matches soft-deleted rows), re-checked under bounded
  // concurrency so candidate accounting stays exact.
  const candidates: Array<{
    entry: (typeof entries)[number];
    pkg: RegistryPackageSummaryRow | null;
    versionKey: string;
    existsRemotely: boolean;
  }> = [];
  let confirmedExisting = 0;
  for (const entry of entries) {
    const identity = entryStorageIdentity(entry);
    if (!identity) continue;
    const pkg = pkgByName.get(identity.index.name) ?? null;
    if (pkg && liveVersionsByPackageId.get(pkg.id)?.has(identity.versionKey)) {
      confirmedExisting += 1;
      continue;
    }
    candidates.push({ entry, pkg, versionKey: identity.versionKey, existsRemotely: false });
    if (candidates.length >= CONDA_PROXY_MAX_PACKAGES) break;
  }
  await mapWithBoundedConcurrency(candidates, CONDA_PROXY_MIRROR_CONCURRENCY, async (candidate) => {
    candidate.existsRemotely =
      candidate.pkg !== null &&
      (await ctx.data.versions.exists(candidate.pkg, candidate.versionKey));
  });
  const pending: typeof entries = [];
  for (const candidate of candidates) {
    if (candidate.existsRemotely) confirmedExisting += 1;
    else pending.push(candidate.entry);
  }
  if (pending.length === 0 && confirmedExisting === 0) return false;

  let mirrored = false;
  await mapWithBoundedConcurrency(pending, CONDA_PROXY_MIRROR_CONCURRENCY, async (entry) => {
    const ok = await mirrorPackage({ subdir, base, upstreamHost, ...entry, ctx });
    if (ok) mirrored = true;
  });
  // A fully-mirrored scan is still a successful refresh: report it as one so
  // the runtime keeps treating this repo as fresh instead of re-fetching the
  // upstream index on every read.
  return mirrored || confirmedExisting > 0;
}

/**
 * Local storage coordinates a repodata entry mirrors to, or null when the
 * entry can never be mirrored (unparsable filename or unusable record).
 * Shared by the skip-existing scan above and `mirrorPackage` so both derive
 * identical package/version identities.
 */
function entryStorageIdentity(input: {
  filename: string;
  kind: CondaPackageKind;
  record: Record<string, unknown>;
}): { index: CondaIndexJson; versionKey: string } | null {
  const coords = parseCondaFilename(input.filename);
  if (!coords) return null;
  // Build the index.json from the upstream repodata record (it carries the same
  // fields). Fall back to the filename coordinates for name/version/build.
  const index = buildIndexFromRecord(input.record, coords);
  if (!index) return null;
  return {
    index,
    versionKey: condaVersionKey(index.version, index.build, input.kind),
  };
}

interface UpstreamRepodata {
  packages: Record<string, unknown>;
  packagesConda: Record<string, unknown>;
}

async function fetchUpstreamRepodata(
  url: string,
  upstreamHost: string,
  ctx: RegistryRequestContext,
): Promise<UpstreamRepodata | null> {
  const res = await upstreamFetch(ctx, url, {
    pinHost: upstreamHost,
    headers: { accept: "application/json" },
  });
  if (!res?.ok) return null;
  // A declared body larger than the index budget is a truncation, not a miss:
  // say so instead of silently mirroring an empty channel.
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (Number.isFinite(declared) && declared > CONDA_PROXY_MAX_REPODATA_BYTES) {
    await res.body?.cancel().catch(() => {});
    ctx.log.warn("upstream repodata exceeds the index size limit", {
      upstreamHost,
      declaredBytes: declared,
      maxBytes: CONDA_PROXY_MAX_REPODATA_BYTES,
    });
    return null;
  }
  const read = await readBoundedBytes(res, CONDA_PROXY_MAX_REPODATA_BYTES);
  if (!read) {
    // Covers both a mid-read connection failure and an unannounced body that
    // crossed the bound; either way this subdir cannot be mirrored now.
    ctx.log.warn("upstream repodata read failed or exceeded the index size limit", {
      upstreamHost,
      maxBytes: CONDA_PROXY_MAX_REPODATA_BYTES,
    });
    return null;
  }
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder().decode(read.bytes));
  } catch {
    return null;
  }
  if (!isJsonObject(json)) return null;
  const packages = isJsonObject(json.packages) ? json.packages : {};
  const packagesConda = isJsonObject(json["packages.conda"]) ? json["packages.conda"] : {};
  return { packages, packagesConda };
}

async function mirrorPackage(input: {
  subdir: string;
  base: string;
  upstreamHost: string;
  filename: string;
  kind: CondaPackageKind;
  record: Record<string, unknown>;
  ctx: RegistryRequestContext;
}): Promise<boolean> {
  const { subdir, base, upstreamHost, filename, kind, record, ctx } = input;
  const identity = entryStorageIdentity({ filename, kind, record });
  if (!identity) return false;

  const { index, versionKey } = identity;
  const existing = await ctx.data.packages.findByName(index.name);
  if (existing && (await ctx.data.versions.exists(existing, versionKey))) return true;

  const declaredSha256 = typeof record.sha256 === "string" ? record.sha256 : null;
  const declaredMd5 = typeof record.md5 === "string" ? record.md5 : null;
  // The upstream repodata is untrusted JSON: refuse to mirror a package the
  // index does not let us verify at all. Newer `.conda` records carry sha256;
  // legacy `.tar.bz2` records may only carry md5.
  if (!declaredSha256 && !declaredMd5) return false;
  const url = `${base}/${subdir}/${encodeURIComponent(filename)}`;
  const downloaded = await fetchPackage(url, upstreamHost, ctx);
  if (!downloaded) return false;
  const { bytes, sha256, md5 } = downloaded;
  // Only store the blob if its bytes hash to every checksum the index
  // advertised.
  if (declaredSha256 && declaredSha256 !== sha256) return false;
  if (declaredMd5 && declaredMd5 !== md5) return false;

  const pkg = existing ?? (await ctx.data.packages.findOrCreate({ name: index.name }));
  const scope = condaBlobScope(subdir, filename);
  await ctx.data.versions.upsertWithBlobRef({
    package: pkg,
    version: versionKey,
    metadata: buildCondaVersionMeta(index, {
      subdir,
      filename,
      packageKind: kind,
      digest: `sha256:${sha256}`,
      sha256,
      md5,
      size: bytes.length,
    }),
    sizeBytes: bytes.length,
    scan: {
      name: index.name,
      version: index.version,
      mediaType: CONDA_MEDIA_TYPE,
    },
    blob: {
      data: bytes,
      kind: CONDA_PACKAGE_KIND,
      scope,
      mediaType: CONDA_MEDIA_TYPE,
      asset: {
        role: CONDA_PACKAGE_KIND,
        scope,
        path: scope,
        mediaType: CONDA_MEDIA_TYPE,
        metadata: {
          name: index.name,
          version: index.version,
          build: index.build,
          subdir,
          filename,
        },
      },
    },
  });
  return true;
}

function buildIndexFromRecord(
  record: Record<string, unknown>,
  coords: { name: string; version: string; build: string },
): CondaIndexJson | null {
  const candidate: Record<string, unknown> = {
    name: typeof record.name === "string" ? record.name : coords.name,
    version: typeof record.version === "string" ? record.version : coords.version,
    build: typeof record.build === "string" ? record.build : coords.build,
  };
  for (const key of [
    "build_number",
    "depends",
    "constrains",
    "subdir",
    "license",
    "license_family",
    "timestamp",
    "track_features",
    "features",
    "noarch",
  ]) {
    if (record[key] !== undefined) candidate[key] = record[key];
  }
  const parsed = CondaIndexJsonSchema.safeParse(candidate);
  if (!parsed.success) return null;
  // The record must agree with the filename coordinates.
  if (
    parsed.data.name !== coords.name ||
    parsed.data.version !== coords.version ||
    parsed.data.build !== coords.build
  ) {
    return null;
  }
  return parsed.data;
}

async function fetchPackage(
  url: string,
  upstreamHost: string,
  ctx: RegistryRequestContext,
): Promise<{ bytes: Uint8Array; sha256: string; md5: string } | null> {
  const res = await upstreamFetch(ctx, url, { pinHost: upstreamHost });
  if (!res?.ok) return null;
  const read = await readBoundedBytes(res, ctx.limits.maxUploadBytes, {
    digests: ["md5", "sha256"],
  });
  const sha256 = read?.digests.sha256?.slice("sha256:".length);
  const md5 = read?.digests.md5;
  if (!read || !sha256 || !md5) return null;
  return { bytes: read.bytes, sha256, md5 };
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
