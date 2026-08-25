import {
  createRegistryAdapterPlugin,
  Errors,
  type RegistryPackageHandle,
  type RegistryRequestContext,
  type RegistryRouteParamSpec,
  registryAdapter,
  requireRegistryPackage,
  serveRegistryBlob,
} from "@hootifactory/registry";
import { conanAuthenticate, conanCheckCredentials, conanPing } from "./conan-auth";
import {
  CONAN_FILE_KIND,
  type ConanFileTarget,
  handleConanFileUpload,
  versionKeyForTarget,
} from "./conan-publish-lifecycle";
import {
  buildConanFilesResponse,
  ConanFilenameSchema,
  ConanPackageIdSchema,
  type ConanReference,
  ConanRevisionSchema,
  ConanSegmentSchema,
  conanFileScope,
  conanJsonResponse,
  conanSearchPatternToRegExp,
  packageVersionKey,
  parseConanInfo,
  parseConanRevisionMeta,
  recipeVersionKey,
  referenceToPackageName,
} from "./conan-validation";

const REGISTRY_TOKEN_SERVICE = "hootifactory";

function segmentParam(what: string): RegistryRouteParamSpec {
  return {
    schema: ConanSegmentSchema,
    code: "NAME_INVALID",
    message: `invalid Conan ${what}`,
  };
}

/** The `/:name/:version/:user/:channel` recipe-reference segments, in path order. */
const referenceParams = {
  name: segmentParam("name"),
  version: segmentParam("version"),
  user: segmentParam("user"),
  channel: segmentParam("channel"),
} as const;

const revisionParam: RegistryRouteParamSpec = {
  schema: ConanRevisionSchema,
  code: "MANIFEST_INVALID",
  message: "invalid Conan revision",
};

const packageIdParam: RegistryRouteParamSpec = {
  schema: ConanPackageIdSchema,
  code: "NAME_INVALID",
  message: "invalid Conan package id",
};

const filenameParam: RegistryRouteParamSpec = {
  schema: ConanFilenameSchema,
  code: "NAME_INVALID",
  message: "invalid Conan filename",
};

/** Assemble the recipe reference from already-validated route params. */
function routeReference(params: {
  name: string;
  version: string;
  user: string;
  channel: string;
}): ConanReference {
  return {
    name: params.name,
    version: params.version,
    user: params.user,
    channel: params.channel,
  };
}

/**
 * Conan v2 REST API for C/C++ recipes and package binaries. Recipes are addressed
 * by `name/version/user/channel` and carry one or more content-hash recipe
 * revisions (rrev); each rrev holds package binaries (package_id), each with their
 * own package revisions (prev). Every transferred file is stored as a CAS blob
 * keyed by reference+revision+filename, modelled as a hootifactory version row.
 */
class ConanAdapterState {
  /** All live revision rows of one kind under a recipe, newest first. */
  private async revisionsOfKind(
    ctx: RegistryRequestContext,
    pkg: RegistryPackageHandle,
    kind: "recipe" | "package",
    pkgScope?: { rrev: string; packageId: string },
  ) {
    const rows = await ctx.data.versions.listLive(pkg, { orderByCreated: "desc" });
    const metas = [];
    for (const row of rows) {
      const meta = parseConanRevisionMeta(row.metadata);
      if (!meta || meta.kind !== kind) continue;
      // Package revisions are scoped to one recipe revision + package id so a
      // listing never bleeds binaries from other recipe revisions.
      if (
        kind === "package" &&
        (meta.rrev !== pkgScope?.rrev || meta.packageId !== pkgScope?.packageId)
      )
        continue;
      metas.push(meta);
    }
    return metas;
  }

  /** Shared find-or-404 on the package stored under a conan reference. */
  private requireRecipe(ctx: RegistryRequestContext, reference: ConanReference) {
    return requireRegistryPackage(ctx, referenceToPackageName(reference));
  }

  /** GET .../revisions for either kind — the newest-first revision list. */
  private async revisionList(
    ctx: RegistryRequestContext,
    reference: ConanReference,
    kind: "recipe" | "package",
    field: "rrev" | "prev",
    pkgScope?: { rrev: string; packageId: string },
  ): Promise<Response> {
    const pkg = await this.requireRecipe(ctx, reference);
    const metas = await this.revisionsOfKind(ctx, pkg, kind, pkgScope);
    if (metas.length === 0) throw Errors.notFound();
    return conanJsonResponse({
      revisions: metas.map((meta) => ({ revision: meta[field], time: meta.time })),
    });
  }

  /** GET .../latest for either kind — the newest single revision. */
  private async latestRevision(
    ctx: RegistryRequestContext,
    reference: ConanReference,
    kind: "recipe" | "package",
    field: "rrev" | "prev",
    pkgScope?: { rrev: string; packageId: string },
  ): Promise<Response> {
    const pkg = await this.requireRecipe(ctx, reference);
    const [latest] = await this.revisionsOfKind(ctx, pkg, kind, pkgScope);
    if (!latest) throw Errors.notFound();
    return conanJsonResponse({ revision: latest[field], time: latest.time });
  }

  /** GET .../revisions/:rev/files for either kind — the file map of one revision. */
  private async revisionFiles(
    ctx: RegistryRequestContext,
    reference: ConanReference,
    versionKey: string,
    kind: "recipe" | "package",
  ): Promise<Response> {
    const pkg = await this.requireRecipe(ctx, reference);
    const row = await ctx.data.versions.findLive(pkg, versionKey);
    const meta = parseConanRevisionMeta(row?.metadata);
    if (meta?.kind !== kind) throw Errors.notFound();
    return conanJsonResponse(buildConanFilesResponse(meta.files));
  }

  /** GET .../revisions — list recipe revisions newest-first. */
  async recipeRevisions(reference: ConanReference, ctx: RegistryRequestContext): Promise<Response> {
    return this.revisionList(ctx, reference, "recipe", "rrev");
  }

  /** GET .../latest — the newest recipe revision. */
  async recipeLatest(reference: ConanReference, ctx: RegistryRequestContext): Promise<Response> {
    return this.latestRevision(ctx, reference, "recipe", "rrev");
  }

  /** GET .../revisions/:rrev/files — the file map of a recipe revision. */
  async recipeFiles(
    reference: ConanReference,
    rrev: string,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    return this.revisionFiles(ctx, reference, recipeVersionKey(rrev), "recipe");
  }

  /** GET .../packages/:pkgid/revisions — package-binary revisions newest-first. */
  async packageRevisions(
    reference: ConanReference,
    rrev: string,
    pkgid: string,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    return this.revisionList(ctx, reference, "package", "prev", { rrev, packageId: pkgid });
  }

  /** GET .../packages/:pkgid/latest — the newest package-binary revision. */
  async packageLatest(
    reference: ConanReference,
    rrev: string,
    pkgid: string,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    return this.latestRevision(ctx, reference, "package", "prev", { rrev, packageId: pkgid });
  }

  /** GET .../packages/:pkgid/revisions/:prev/files — package-binary file map. */
  async packageFiles(
    reference: ConanReference,
    rrev: string,
    pkgid: string,
    prev: string,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    return this.revisionFiles(ctx, reference, packageVersionKey(rrev, pkgid, prev), "package");
  }

  /** GET .../files/:filename — serve a stored recipe or package file blob. */
  async fileDownload(
    target: ConanFileTarget,
    _req: Request,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    const pkg = await this.requireRecipe(ctx, target.reference);
    const version = versionKeyForTarget(target);
    const row = await ctx.data.versions.findLive(pkg, version);
    const meta = parseConanRevisionMeta(row?.metadata);
    const entry = meta?.files[target.filename];
    if (!meta || !entry) throw Errors.notFound();
    const reference = referenceToPackageName(target.reference);
    const scope = conanFileScope({
      reference,
      rrev: target.rrev,
      packageId: target.packageId,
      prev: target.prev,
      filename: target.filename,
    });
    return serveRegistryBlob(ctx, {
      digest: entry.blobDigest,
      kind: CONAN_FILE_KIND,
      scope,
      contentType: "application/octet-stream",
      blocked: () =>
        conanJsonResponse({ error: "artifact blocked by scan policy" }, { status: 403 }),
    });
  }

  /**
   * GET /v2/conans/search?q=<glob> — recipe search. Returns Conan's
   * `{ "results": ["name/version@user/channel", ...] }`, honouring the `?q=` glob
   * (`*`/`?` wildcards) and the optional `?ignorecase=` flag. With no pattern all
   * recipes are returned. The package names stored in this module are already the
   * canonical `name/version@user/channel` references.
   */
  async recipeSearch(req: Request, ctx: RegistryRequestContext): Promise<Response> {
    const url = new URL(req.url);
    const pattern = url.searchParams.get("q") ?? url.searchParams.get("query") ?? "*";
    const ignoreCase = url.searchParams.get("ignorecase") !== "False";
    const matcher = conanSearchPatternToRegExp(pattern, ignoreCase);
    const names = await ctx.data.packages.listNames();
    const results = names
      .map((row) => row.name)
      .filter((name) => matcher.test(name))
      .sort();
    return conanJsonResponse({ results });
  }

  /**
   * GET .../search and GET .../revisions/:rrev/search — package-configuration
   * search. Enumerates the binary package_ids under a recipe revision (the latest
   * recipe revision when no rrev is given), returning each one's
   * `{ settings, options, requires }` parsed from its stored `conaninfo.txt`.
   * Shape: `{ "<package_id>": { settings, options, requires } }`.
   */
  async packageConfigSearch(
    reference: ConanReference,
    rrevRaw: string | undefined,
    ctx: RegistryRequestContext,
  ): Promise<Response> {
    const pkg = await this.requireRecipe(ctx, reference);
    let rrev: string;
    if (rrevRaw === undefined) {
      const [latest] = await this.revisionsOfKind(ctx, pkg, "recipe");
      if (!latest) throw Errors.notFound();
      rrev = latest.rrev;
    } else {
      rrev = rrevRaw;
    }
    const referenceName = referenceToPackageName(reference);
    // Newest package revision per package_id under this recipe revision.
    const rows = await ctx.data.versions.listLive(pkg, { orderByCreated: "desc" });
    const seen = new Set<string>();
    const out: Record<
      string,
      { settings: Record<string, string>; options: Record<string, string>; requires: string[] }
    > = {};
    for (const row of rows) {
      const meta = parseConanRevisionMeta(row.metadata);
      if (meta?.kind !== "package" || meta.rrev !== rrev || !meta.packageId || !meta.prev) {
        continue;
      }
      if (seen.has(meta.packageId)) continue;
      seen.add(meta.packageId);
      const info = meta.files["conaninfo.txt"];
      if (!info) {
        out[meta.packageId] = { settings: {}, options: {}, requires: [] };
        continue;
      }
      const scope = conanFileScope({
        reference: referenceName,
        rrev,
        packageId: meta.packageId,
        prev: meta.prev,
        filename: "conaninfo.txt",
      });
      const blob = await ctx.data.content.getBlobRef({
        digest: info.blobDigest,
        kind: CONAN_FILE_KIND,
        scope,
      });
      if (!blob) {
        out[meta.packageId] = { settings: {}, options: {}, requires: [] };
        continue;
      }
      const text = await new Response(blob.get()).text();
      out[meta.packageId] = parseConanInfo(text);
    }
    return conanJsonResponse(out);
  }
}

const conanDefinition = registryAdapter("conan")
  .stateClass(ConanAdapterState)
  .module((module) =>
    module
      .displayName("Conan")
      .mount("conan")
      // `virtualizable` only: no proxyIngest/upstream mirror is implemented.
      .capabilities("virtualizable")
      .acceptsRegistryBearerToken()
      .errorResponseKind("singleError")
      .compressibleHandlers(
        "recipeRevisions",
        "recipeLatest",
        "recipeFiles",
        "packageRevisions",
        "packageLatest",
        "packageFiles",
        "recipeSearch",
        "packageConfigSearch",
        "packageRevisionSearch",
      ),
  )
  .scan({
    defaultOsvEcosystem: "ConanCenter",
    dependencyGraph: () => ({ deps: {}, purlType: "conan" }),
    referencedDigests: (metadata) => {
      const meta = parseConanRevisionMeta(metadata);
      if (!meta) return [];
      return Object.values(meta.files).map((file) => file.blobDigest);
    },
  })
  .registryBearerAuth({ service: REGISTRY_TOKEN_SERVICE })
  .permissions((p) =>
    p.byParams([
      p.artifactRule({
        param: "filename",
        normalize: (filename, { params }) => {
          const { name, version, user, channel, rrev } = params;
          if (!name || !version || !user || !channel || !rrev) return null;
          return conanFileScope({
            reference: referenceToPackageName({ name, version, user, channel }),
            rrev,
            packageId: params.pkgid,
            prev: params.prev,
            filename,
          });
        },
        packageName: ({ params }) => {
          const { name, version, user, channel } = params;
          return name && version && user && channel
            ? referenceToPackageName({ name, version, user, channel })
            : undefined;
        },
      }),
      p.packageRule({
        param: "channel",
        normalize: (channel, { params }) => {
          const { name, version, user } = params;
          return name && version && user
            ? referenceToPackageName({ name, version, user, channel })
            : null;
        },
      }),
    ]),
  )
  .routes((route) => [
    // ── prelude ────────────────────────────────────────────────────────────
    route.get("/v1/ping", "ping").handle(() => conanPing()),
    route
      .get("/v2/users/authenticate", "authenticate")
      .handle(({ req, ctx }) => conanAuthenticate(req, ctx)),
    route
      .post("/v2/users/authenticate", "authenticatePost")
      .handle(({ req, ctx }) => conanAuthenticate(req, ctx)),
    route
      .get("/v2/users/check_credentials", "checkCredentials")
      .handle(({ ctx }) => conanCheckCredentials(ctx)),
    // ── recipe search ────────────────────────────────────────────────────────
    route
      .searchGet("/v2/conans/search", "recipeSearch")
      .calls((state, { req, ctx }) => state.recipeSearch(req, ctx)),
    // ── package-binary routes ────────────────────────────────────────────────
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files",
        "packageFiles",
      )
      .params({
        ...referenceParams,
        rrev: revisionParam,
        pkgid: packageIdParam,
        prev: revisionParam,
      })
      .calls((state, { params, ctx }) =>
        state.packageFiles(routeReference(params), params.rrev, params.pkgid, params.prev, ctx),
      ),
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
        "packageFileDownload",
      )
      .params({
        ...referenceParams,
        rrev: revisionParam,
        pkgid: packageIdParam,
        prev: revisionParam,
        filename: filenameParam,
      })
      .calls((state, { params, req, ctx }) =>
        state.fileDownload(
          {
            reference: routeReference(params),
            rrev: params.rrev,
            packageId: params.pkgid,
            prev: params.prev,
            filename: params.filename,
          },
          req,
          ctx,
        ),
      ),
    route
      .put(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
        "packageFileUpload",
      )
      .params({
        ...referenceParams,
        rrev: revisionParam,
        pkgid: packageIdParam,
        prev: revisionParam,
        filename: filenameParam,
      })
      .handle(({ params, req, ctx }) =>
        handleConanFileUpload(
          {
            reference: routeReference(params),
            rrev: params.rrev,
            packageId: params.pkgid,
            prev: params.prev,
            filename: params.filename,
          },
          req,
          ctx,
        ),
      ),
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/latest",
        "packageLatest",
      )
      .params({ ...referenceParams, rrev: revisionParam, pkgid: packageIdParam })
      .calls((state, { params, ctx }) =>
        state.packageLatest(routeReference(params), params.rrev, params.pkgid, ctx),
      ),
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions",
        "packageRevisions",
      )
      .params({ ...referenceParams, rrev: revisionParam, pkgid: packageIdParam })
      .calls((state, { params, ctx }) =>
        state.packageRevisions(routeReference(params), params.rrev, params.pkgid, ctx),
      ),
    // ── package-configuration search ─────────────────────────────────────────
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/search",
        "packageRevisionSearch",
      )
      .params({ ...referenceParams, rrev: revisionParam })
      .calls((state, { params, ctx }) =>
        state.packageConfigSearch(routeReference(params), params.rrev, ctx),
      ),
    // ── recipe-file routes ───────────────────────────────────────────────────
    route
      .get("/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files", "recipeFiles")
      .params({ ...referenceParams, rrev: revisionParam })
      .calls((state, { params, ctx }) =>
        state.recipeFiles(routeReference(params), params.rrev, ctx),
      ),
    route
      .get(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
        "recipeFileDownload",
      )
      .params({ ...referenceParams, rrev: revisionParam, filename: filenameParam })
      .calls((state, { params, req, ctx }) =>
        state.fileDownload(
          { reference: routeReference(params), rrev: params.rrev, filename: params.filename },
          req,
          ctx,
        ),
      ),
    route
      .put(
        "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
        "recipeFileUpload",
      )
      .params({ ...referenceParams, rrev: revisionParam, filename: filenameParam })
      .handle(({ params, req, ctx }) =>
        handleConanFileUpload(
          { reference: routeReference(params), rrev: params.rrev, filename: params.filename },
          req,
          ctx,
        ),
      ),
    // ── recipe-revision routes ───────────────────────────────────────────────
    route
      .get("/v2/conans/:name/:version/:user/:channel/latest", "recipeLatest")
      .params(referenceParams)
      .calls((state, { params, ctx }) => state.recipeLatest(routeReference(params), ctx)),
    route
      .get("/v2/conans/:name/:version/:user/:channel/revisions", "recipeRevisions")
      .params(referenceParams)
      .calls((state, { params, ctx }) => state.recipeRevisions(routeReference(params), ctx)),
    route
      .get("/v2/conans/:name/:version/:user/:channel/search", "packageConfigSearch")
      .params(referenceParams)
      .calls((state, { params, ctx }) =>
        state.packageConfigSearch(routeReference(params), undefined, ctx),
      ),
  ]);

export class ConanAdapter extends conanDefinition.adapterClass() {}
export const conanRegistryPlugin = createRegistryAdapterPlugin(ConanAdapter);
