import {
  createRegistryAdapterPlugin,
  Errors,
  jsonResponseWithEtag,
  parseRegistryInput,
  type RegistryRequestContext,
  type RegistryRouteParamSpec,
  registryAdapter,
  serveRegistryBlob,
  textEtag,
  textResponseWithEtag,
} from "@hootifactory/registry";
import { handleScoopPublish, scoopBlobScope } from "./scoop-publish-lifecycle";
import {
  buildScoopAppManifest,
  parseScoopVersionMeta,
  ScoopAppNameSchema,
  ScoopFilenameSchema,
  ScoopVersionSchema,
} from "./scoop-validation";

function parseAppName(app: string): string {
  return parseRegistryInput(ScoopAppNameSchema, app, {
    code: "NAME_INVALID",
    message: "invalid Scoop app name",
  });
}

const appParam: RegistryRouteParamSpec = {
  schema: ScoopAppNameSchema,
  code: "NAME_INVALID",
  message: "invalid Scoop app name",
};

const versionParam: RegistryRouteParamSpec = {
  schema: ScoopVersionSchema,
  code: "MANIFEST_INVALID",
  message: "invalid Scoop version",
};

const INDEX_CACHE_MAX_ENTRIES = 64;

interface CachedIndex {
  body: string;
  etag: string;
  headers: Record<string, string>;
}

/**
 * Scoop bucket. A repo's mount URL is added as a `scoop bucket`, and clients then
 * fetch JSON app manifests (`<app>.json`) plus a convenience `index.json`. Publish
 * is a hootifactory extension: real Scoop buckets are git repos PR'd by hand, so we
 * accept a `PUT /<app>` of the manifest + artifact and host the blob ourselves.
 */
class ScoopAdapterState {
  private readonly indexCache = new Map<string, CachedIndex>();
  /** Bumped on invalidation so in-flight index builds skip caching stale snapshots. */
  private readonly indexGenerations = new Map<string, number>();

  /** `GET /index.json` — `{<app>: {version}}` over live packages + their latest version. */
  async index(req: Request, ctx: RegistryRequestContext): Promise<Response> {
    const cached = this.indexCache.get(ctx.repo.id);
    if (cached) return textResponseWithEtag(req, cached.body, cached.headers, cached.etag);

    const generation = this.indexGenerations.get(ctx.repo.id) ?? 0;
    const names = await ctx.data.packages.listNames();
    const index: Record<string, { version: string }> = {};
    // Codepoint ordering (not locale-sensitive `localeCompare`) so the ETag is
    // byte-stable across hosts/locales.
    for (const { name } of [...names].sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    )) {
      const pkg = await ctx.data.packages.findByName(name);
      if (!pkg) continue;
      const latest = await this.latestMeta(ctx, pkg);
      if (latest) index[name] = { version: latest.version };
    }
    const body = JSON.stringify(index) ?? "null";
    const headers = { "content-type": "application/json; charset=utf-8" };
    const etag = textEtag(body);
    if ((this.indexGenerations.get(ctx.repo.id) ?? 0) !== generation)
      return textResponseWithEtag(req, body, headers, etag);
    this.rememberIndex(ctx.repo.id, { body, etag, headers });
    return textResponseWithEtag(req, body, headers, etag);
  }

  private clearIndexCache(ctx: RegistryRequestContext): void {
    this.indexCache.delete(ctx.repo.id);
    this.indexGenerations.set(ctx.repo.id, (this.indexGenerations.get(ctx.repo.id) ?? 0) + 1);
  }

  private rememberIndex(key: string, value: CachedIndex): void {
    this.indexCache.set(key, value);
    while (this.indexCache.size > INDEX_CACHE_MAX_ENTRIES) {
      const oldest = this.indexCache.keys().next().value;
      if (!oldest) break;
      this.indexCache.delete(oldest);
    }
  }

  /** `GET /<app>.json` — the app manifest assembled from the latest live version. */
  async manifest(appRaw: string, req: Request, ctx: RegistryRequestContext): Promise<Response> {
    if (!appRaw.toLowerCase().endsWith(".json")) throw Errors.notFound();
    const app = parseAppName(appRaw.slice(0, -".json".length));
    const pkg = await ctx.data.packages.findByName(app);
    if (!pkg) throw Errors.notFound();
    const meta = await this.latestMeta(ctx, pkg);
    if (!meta) throw Errors.notFound();
    const downloadUrl = `${ctx.baseUrl}/${ctx.repo.mountPath}/download/${encodeURIComponent(
      app,
    )}/${encodeURIComponent(meta.version)}/${encodeURIComponent(meta.filename)}`;
    return jsonResponseWithEtag(req, buildScoopAppManifest(meta, downloadUrl));
  }

  /** `GET /download/<app>/<version>/<filename>` — serve the hosted artifact blob. */
  async download(
    app: string,
    version: string,
    filename: string,
    _req: Request,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    const pkg = await ctx.data.packages.findByName(app);
    if (!pkg) throw Errors.notFound();
    const row = await ctx.data.versions.findLive(pkg, version);
    const meta = parseScoopVersionMeta(row?.metadata);
    // The requested filename must match the canonical artifact this version stored.
    if (!meta || meta.filename !== filename) throw Errors.notFound();
    return serveRegistryBlob(ctx, {
      digest: meta.blobDigest,
      kind: "scoop_artifact",
      scope: scoopBlobScope(app, version, filename),
      contentType: "application/octet-stream",
      blocked: () => new Response("blocked by scan policy", { status: 403 }),
    });
  }

  async publish(app: string, req: Request, ctx: RegistryRequestContext): Promise<Response> {
    const response = await handleScoopPublish(app, req, ctx);
    if (response.status === 201) this.clearIndexCache(ctx);
    return response;
  }

  /** Latest live version's stored metadata (versions ordered by creation). */
  async latestMeta(
    ctx: RegistryRequestContext,
    pkg: { id: string; orgId: string; repositoryId: string; name: string },
  ) {
    const rows = await ctx.data.versions.listLive(pkg, { orderByCreated: "desc" });
    for (const row of rows) {
      const meta = parseScoopVersionMeta(row.metadata);
      if (meta) return meta;
    }
    return null;
  }
}

function isValidName(name: string): boolean {
  return ScoopAppNameSchema.safeParse(name).success;
}

/** App name a route param addresses, stripping the `.json` suffix on manifest reads. */
function scoopAppName(app: string | undefined, handlerId: string): string | null {
  if (!app) return null;
  const stripped =
    handlerId === "manifest" && app.toLowerCase().endsWith(".json")
      ? app.slice(0, -".json".length)
      : app;
  return isValidName(stripped) ? stripped : null;
}

const scoopDefinition = registryAdapter("scoop")
  .stateClass(ScoopAdapterState)
  .module((module) =>
    module
      .displayName("Scoop")
      .mount("scoop")
      .capabilities("virtualizable")
      .errorResponseKind("singleError")
      .compressibleHandlers("index", "manifest"),
  )
  .scan((scan) => scan.referencedDigestPaths("blobDigest"))
  .basicAuth()
  .permissions((p) =>
    p.byParams([
      p.artifactRule({
        param: "filename",
        normalize: (filename, { match, params }) => {
          const app = scoopAppName(params.app, match.entry.handlerId);
          return app && params.version ? scoopBlobScope(app, params.version, filename) : null;
        },
        packageName: ({ match, params }) =>
          scoopAppName(params.app, match.entry.handlerId) ?? undefined,
      }),
      p.packageRule({
        param: "app",
        normalize: (app, { match }) => scoopAppName(app, match.entry.handlerId),
      }),
    ]),
  )
  .routes((route) => [
    // `/index.json` is a literal segment declared before `/:app` so it cannot be
    // shadowed by the app-manifest route (route-matcher tries routes in order).
    route.get("/index.json", "index").calls((state, { req, ctx }) => state.index(req, ctx)),
    route
      .get("/download/:app/:version/:filename", "download")
      .params({
        app: appParam,
        version: versionParam,
        filename: {
          schema: ScoopFilenameSchema,
          code: "NAME_INVALID",
          message: "invalid artifact filename",
        },
      })
      .calls((state, { params, req, ctx }) =>
        state.download(params.app, params.version, params.filename, req, ctx),
      ),
    route
      .get("/:app", "manifest")
      .calls((state, { params, req, ctx }) => state.manifest(params.app, req, ctx)),
    route
      .put("/:app", "publish")
      .params({ app: appParam })
      .calls((state, { params, req, ctx }) => state.publish(params.app, req, ctx)),
  ]);

export class ScoopAdapter extends scoopDefinition.adapterClass() {}
export const scoopRegistryPlugin = createRegistryAdapterPlugin(ScoopAdapter);
