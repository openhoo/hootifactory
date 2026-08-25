import {
  digestHex,
  publishImmutableVersionBlobResponse,
  type RegistryRequestContext,
} from "@hootifactory/registry";
import { buildHackageVersionMeta } from "./hackage-metadata";
import { parseHackagePublishRequest } from "./hackage-publish";
import { HackageVersionMetaSchema, sdistFilename } from "./hackage-validation";

const SDIST_MEDIA_TYPE = "application/gzip";

/** Stable blob-ref scope for a published Hackage sdist. */
export function hackageBlobScope(name: string, version: string): string {
  return `${name}@${version}`;
}

export async function handleHackagePublish(
  id: { name: string; version: string } | null,
  req: Request,
  ctx: RegistryRequestContext,
): Promise<Response> {
  const parsed = await parseHackagePublishRequest(id, req);
  if (!parsed.ok) {
    return Response.json({ error: parsed.error.error }, { status: parsed.error.status });
  }
  const { name, version, cabal, fields, sdist } = parsed.plan;
  // Every read path drops versions whose stored metadata fails
  // HackageVersionMetaSchema, which would strand this slot behind an eternal
  // 409. Enforce the same bounds at publish time; blob coordinates are
  // store-assigned, so syntactically valid stand-ins keep the check focused
  // on the publisher-controlled fields.
  const metaProbe = HackageVersionMetaSchema.safeParse(
    buildHackageVersionMeta(fields, {
      cabal,
      digest: `sha256:${"0".repeat(64)}`,
      sha256: "0".repeat(64),
    }),
  );
  if (!metaProbe.success) {
    return Response.json({ error: "package metadata exceeds size limits" }, { status: 400 });
  }
  const scope = hackageBlobScope(name, version);

  return publishImmutableVersionBlobResponse(ctx, {
    package: { name },
    version,
    kind: "hackage_sdist",
    scope,
    blob: {
      data: sdist,
      kind: "hackage_sdist",
      scope,
      mediaType: SDIST_MEDIA_TYPE,
    },
    metadata: (stored) =>
      buildHackageVersionMeta(fields, {
        cabal,
        digest: stored.digest,
        sha256: digestHex(stored.digest),
      }),
    sizeBytes: sdist.length,
    scan: { name, version, mediaType: SDIST_MEDIA_TYPE },
    asset: (stored) => ({
      role: "hackage_sdist",
      scope,
      path: sdistFilename(name, version),
      mediaType: SDIST_MEDIA_TYPE,
      metadata: { name, version, sha256: digestHex(stored.digest) },
    }),
    // Hackage releases are immutable: a re-publish of an existing version conflicts.
    versionConflict: (pkg) => ctx.data.versions.exists(pkg, version),
    conflictResponse: () => Response.json({ error: "version already exists" }, { status: 409 }),
    successResponse: () =>
      Response.json({ ok: true, package: `${name}-${version}` }, { status: 200 }),
  });
}
