import {
  publishImmutableVersionBlobMapped,
  type RegistryRequestContext,
} from "@hootifactory/registry";
import { buildAlpineVersionMeta } from "./alpine-meta";
import {
  apkFilename,
  isValidAlpineArch,
  isValidAlpineName,
  isValidAlpineVersion,
} from "./alpine-validation";
import { parseApk } from "./apk-parse";

/** Blob/asset kind for stored `.apk` files. */
export const ALPINE_APK_KIND = "alpine_apk";
const APK_MEDIA_TYPE = "application/vnd.alpine.apk";

/** Stable blob-ref scope for a published `.apk`: `<arch>/<name>-<version>.apk`. */
export function alpineBlobScope(arch: string, filename: string): string {
  return `${arch}/${filename}`;
}

/**
 * The internal version-row key for a published `.apk`. Version uniqueness is keyed
 * per `(package, version)`, so the same apk version (e.g. `1.2.3-r0`) must be
 * publishable for several architectures of one package — a standard multi-arch
 * Alpine repository layout. We qualify the stored key with the arch to keep those
 * distinct; the index's `V:` field and the download filename still use the bare
 * `.PKGINFO` version (carried in the persisted metadata), so this stays internal.
 */
export function alpineVersionKey(arch: string, version: string): string {
  return `${arch}/${version}`;
}

export interface AlpinePublishResult {
  status: number;
  body: Record<string, unknown>;
}

/**
 * Publish a `.apk` into `<arch>`. The body is the raw package; we parse its
 * `.PKGINFO`, store the blob, and persist the metadata the APKINDEX is rebuilt
 * from. The on-disk `<arch>` segment must match the package's own `arch` field.
 * When the request carried a `<filename>` path segment (the named-publish route,
 * whose authorization is scoped to that segment), it must equal the canonical
 * `<name>-<version>.apk` derived from `.PKGINFO` — otherwise the authorized
 * scope and the written scope would diverge (a confused-deputy write).
 */
export async function handleAlpinePublish(
  arch: string,
  req: Request,
  ctx: RegistryRequestContext,
  urlFilename?: string,
): Promise<AlpinePublishResult> {
  const bytes = new Uint8Array(await req.arrayBuffer());
  const parsed = parseApk(bytes);
  if (!parsed.ok) {
    const message =
      parsed.reason === "missing_pkginfo"
        ? "package is missing a valid .PKGINFO"
        : "malformed .apk archive";
    return { status: 422, body: { error: message } };
  }

  const { info, checksum } = parsed;
  if (
    !isValidAlpineName(info.name) ||
    !isValidAlpineVersion(info.version) ||
    !isValidAlpineArch(info.arch)
  ) {
    return { status: 422, body: { error: "package has an invalid name, version, or arch" } };
  }
  // Mirror the read-side `AlpineVersionMetaSchema` bounds here: every reader
  // re-parses persisted metadata through `parseAlpineVersionMeta`, which drops
  // the whole row when any bound is violated. Rejecting up front keeps a 201
  // meaning "servable" instead of stranding an acknowledged but invisible
  // version behind the immutable-artifact 409.
  if (
    (info.description !== null && info.description.length > 4096) ||
    info.depends.length > 4096 ||
    info.depends.some((depend) => depend.length < 1 || depend.length > 256) ||
    info.provides.length > 4096 ||
    info.provides.some((provide) => provide.length < 1 || provide.length > 256) ||
    (info.size !== null && (!Number.isSafeInteger(info.size) || info.size < 0))
  ) {
    return { status: 422, body: { error: "package metadata exceeds supported limits" } };
  }
  if (info.arch !== arch) {
    return {
      status: 400,
      body: { error: `package arch '${info.arch}' does not match upload arch '${arch}'` },
    };
  }

  const filename = apkFilename(info.name, info.version);
  if (urlFilename !== undefined && urlFilename !== filename) {
    return {
      status: 400,
      body: {
        error: `upload filename '${urlFilename}' does not match package '${filename}'`,
      },
    };
  }
  const scope = alpineBlobScope(arch, filename);
  const versionKey = alpineVersionKey(arch, info.version);

  return publishImmutableVersionBlobMapped<AlpinePublishResult>(ctx, {
    package: { name: info.name },
    version: versionKey,
    kind: ALPINE_APK_KIND,
    scope,
    blob: {
      data: bytes,
      kind: ALPINE_APK_KIND,
      scope,
      mediaType: APK_MEDIA_TYPE,
    },
    metadata: (stored) =>
      buildAlpineVersionMeta(info, {
        digest: stored.digest,
        checksum,
        size: bytes.byteLength,
        filename,
      }),
    sizeBytes: bytes.byteLength,
    scan: {
      name: info.name,
      version: info.version,
      mediaType: APK_MEDIA_TYPE,
    },
    asset: () => ({
      role: ALPINE_APK_KIND,
      scope,
      path: scope,
      mediaType: APK_MEDIA_TYPE,
      metadata: { arch, name: info.name, version: info.version, checksum },
    }),
    // `.apk` artifacts are immutable: a re-publish of an existing (arch, version)
    // conflicts, but the same version under a different arch is allowed.
    versionConflict: (pkg) => ctx.data.versions.exists(pkg, versionKey),
    conflict: () => ({ status: 409, body: { error: "version already exists" } }),
    success: () => ({
      status: 201,
      body: { ok: true, name: info.name, version: info.version, arch },
    }),
  });
}
