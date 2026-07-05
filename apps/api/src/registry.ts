import {
  logger,
  recordRegistryRequest,
  setActiveSpanAttributes,
  withLogAttributes,
  withSpan,
} from "@hootifactory/observability";
import {
  Errors,
  type HttpMethod,
  RegistryError,
  registryErrorResponseForModule,
  registryErrorToModuleResponse,
  registryPlugins,
} from "@hootifactory/registry";
import {
  resolveRegistryRouteMatch,
  resolveRepository,
} from "@hootifactory/registry-platform/routing";
import {
  authorizeRoute,
  buildRegistryRequestContext,
  dispatchByRepoKind,
  registryAuthorizationDeniedResponse,
  repoModuleSpanAttributes,
  serveWebFallback,
} from "@hootifactory/registry-platform/runtime";
import type { Context } from "hono";
import { registryAppRouteSegments, tryHandleAppRoute } from "./registry-app-routes";
import { stripBodyForFallbackHead } from "./registry-utils";
import { compressRegistryResponse } from "./response-compression";
import type { AppEnv } from "./types";

function compressionPrincipalScope(principal: AppEnv["Variables"]["principal"]): string {
  if (principal.kind === "user") return `user:${principal.userId}`;
  if (principal.kind === "token")
    return `token:${principal.tokenId}:${principal.ownerUserId ?? ""}`;
  if (principal.kind === "registryToken") return `registry:${principal.subject}`;
  return principal.kind;
}

/**
 * Catch-all registry dispatch: resolve repo -> adapter -> route -> authorize ->
 * handle. Runs after all explicit app routes.
 */
export async function handleRegistryRequest(c: Context<AppEnv>): Promise<Response> {
  // Module-owned app-level routes (e.g. an auth/token service) are dispatched
  // before repo-mounted traffic so modules can serve protocol-prelude endpoints.
  const appRouteResponse = await tryHandleAppRoute(c);
  if (appRouteResponse) return appRouteResponse;

  const url = new URL(c.req.url);
  const method = c.req.method as HttpMethod;
  const resolution = await withSpan(
    "registry.resolve_repository",
    { "url.path": url.pathname, "http.request.method": method },
    async (span) => {
      const resolved = await resolveRepository(url.pathname);
      span.setAttribute("registry.repository.resolved", Boolean(resolved));
      if (resolved) {
        span.setAttributes(repoModuleSpanAttributes({ id: resolved.repo.moduleId }, resolved.repo));
      }
      return resolved;
    },
  );
  if (!resolution) {
    if (c.req.method === "GET") {
      const web = await withSpan("web.spa_fallback", { "url.path": url.pathname }, () =>
        serveWebFallback(url.pathname, {
          registryMountSegments: [
            ...registryPlugins.all().map((plugin) => plugin.mountSegment),
            ...registryAppRouteSegments(),
          ],
        }),
      );
      if (web) return web;
    }
    logger.debug("registry repository not found", { path: url.pathname, method });
    throw Errors.nameUnknown({ path: url.pathname });
  }

  const { repo, rest } = resolution;
  return await withLogAttributes(
    {
      "registry.repository.kind": repo.kind,
      "registry.repository": repo.name,
      "registry.module.id": repo.moduleId,
    },
    async () => {
      const adapter = registryPlugins.lookup(repo.moduleId);
      if (!adapter) throw Errors.unsupported({ moduleId: repo.moduleId });
      setActiveSpanAttributes(repoModuleSpanAttributes(adapter, repo));

      const { match, fellBackToGet, httpRoute, spanAttributes } = resolveRegistryRouteMatch(
        repo,
        registryPlugins.routesFor(repo.moduleId),
        method,
        rest,
        { nameUnknownOnMiss: adapter.capabilities.contentAddressable },
      );
      c.get("httpTelemetry").setRoute(httpRoute);
      setActiveSpanAttributes(spanAttributes);
      const recordOutcome = (statusCode: number, outcome: "ok" | "denied" | "error") =>
        recordRegistryRequest({
          method,
          moduleId: repo.moduleId,
          repoKind: repo.kind,
          handler: match.entry.handlerId,
          route: match.entry.pattern,
          statusCode,
          outcome,
        });
      const deny = (input: Parameters<typeof registryErrorResponseForModule>[1]) => {
        const response = registryErrorResponseForModule(adapter, input);
        recordOutcome(response.status, "denied");
        return response;
      };

      return await withLogAttributes(
        {
          "registry.handler": match.entry.handlerId,
          "registry.route": match.entry.pattern,
        },
        async () => {
          const principal = c.get("principal");
          if (principal.kind === "registryToken" && !adapter.acceptsRegistryBearerToken) {
            logger.debug("registry token rejected for module", {
              repo: repo.name,
              moduleId: repo.moduleId,
            });
            return deny({
              status: 403,
              code: "DENIED",
              message: "registry bearer tokens are not valid for this registry module",
            });
          }
          const ctx = buildRegistryRequestContext(repo, principal);

          let authorization: Awaited<ReturnType<typeof authorizeRoute>>;
          try {
            authorization = await withSpan(
              "registry.authorize",
              {
                "auth.principal.kind": principal.kind,
                "registry.repository.name": repo.name,
              },
              async (span) => {
                const result = await authorizeRoute(adapter, method, match, ctx);
                span.setAttributes({
                  "auth.action": result.permission.action,
                  "auth.decision": result.decision.allowed ? "allowed" : "denied",
                  "auth.decision.code": result.decision.code,
                  "registry.permission.repository": result.repositoryName,
                });
                return result;
              },
            );
          } catch (err) {
            // Route-level param validation runs inside requiredPermission, so a
            // garbage param surfaces here as a RegistryError BEFORE authorization
            // (400 parse error rather than 401/403). Render it with the module's
            // error shape, exactly as a handler-thrown RegistryError would be.
            if (err instanceof RegistryError) {
              const response = registryErrorToModuleResponse(adapter, err);
              recordOutcome(response.status, "error");
              logger.debug("registry route param validation failed", {
                repo: repo.name,
                moduleId: repo.moduleId,
                handler: match.entry.handlerId,
                code: err.code,
                status: err.status,
              });
              return response;
            }
            throw err;
          }
          const { decision, permission: perm } = authorization;
          setActiveSpanAttributes({ "auth.action": perm.action });

          if (!decision.allowed) {
            return registryAuthorizationDeniedResponse({
              repo,
              adapter,
              ctx,
              principal,
              decision,
              permission: perm,
              registryAuthFailure: c.get("registryAuthFailure"),
              deny,
            });
          }

          const res = await dispatchByRepoKind(repo.kind, adapter, match, c.req.raw, ctx);
          recordOutcome(res.status, res.status < 400 ? "ok" : "error");
          logger.debug("registry request completed", {
            repo: repo.name,
            moduleId: repo.moduleId,
            handler: match.entry.handlerId,
            status: res.status,
          });
          return compressRegistryResponse(c.req.raw, stripBodyForFallbackHead(fellBackToGet, res), {
            module: adapter,
            handlerId: match.entry.handlerId,
            cacheScope: [
              repo.id,
              repo.mountPath,
              match.entry.pattern,
              url.pathname,
              url.search,
              compressionPrincipalScope(principal),
            ].join("\n"),
          });
        },
      );
    },
  );
}
