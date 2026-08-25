import { memberSearchRequest, mergeSearchBodies, searchWindow } from "@hootifactory/registry";

export interface NpmSearchBody {
  objects?: Array<{ package?: { name?: unknown; links?: unknown }; [key: string]: unknown }>;
  total?: number;
  [key: string]: unknown;
}

const NPM_MEMBER_SEARCH_SIZE = 250;

export function npmSearchWindow(req: Request): { from: number; size: number } {
  const [from, size] = searchWindow(
    req,
    { name: "from", fallback: 0, min: 0, max: 10_000 },
    { name: "size", fallback: 20, min: 0, max: 100 },
  );
  return { from, size };
}

export function allNpmSearchResultsRequest(req: Request): Request {
  return memberSearchRequest(req, "from", "size", NPM_MEMBER_SEARCH_SIZE);
}

export function parseNpmSearchBody(value: unknown): NpmSearchBody | null {
  if (!value || typeof value !== "object") return null;
  const body = value as NpmSearchBody;
  if (!Array.isArray(body.objects)) return null;
  if (body.total !== undefined && typeof body.total !== "number") return null;
  return body;
}

export function rewriteNpmSearchBodyLinks(
  body: NpmSearchBody | null,
  memberMountPath: string,
  virtualMountPath: string,
): NpmSearchBody | null {
  if (!body || memberMountPath === virtualMountPath) return body;
  return {
    ...body,
    objects: body.objects?.map((object) => {
      const links = object.package?.links;
      if (!links || typeof links !== "object") return object;
      return {
        ...object,
        package: {
          ...object.package,
          links: Object.fromEntries(
            Object.entries(links).map(([key, value]) => [
              key,
              typeof value === "string"
                ? rewriteMountPathInUrl(value, memberMountPath, virtualMountPath)
                : value,
            ]),
          ),
        },
      };
    }),
  };
}

export function mergeNpmSearchBodies(
  bodies: Iterable<NpmSearchBody | null>,
  window: { from: number; size: number },
): { objects: unknown[]; total: number } {
  const merged = mergeSearchBodies(
    bodies,
    { offset: window.from, limit: window.size },
    {
      itemsOf: (body) => body?.objects,
      keyOf: (object) => (typeof object.package?.name === "string" ? object.package.name : null),
    },
  );
  return { objects: merged.items, total: merged.total };
}

function rewriteMountPathInUrl(
  value: string,
  memberMountPath: string,
  virtualMountPath: string,
): string {
  const marker = `/${memberMountPath.replace(/^\/+|\/+$/g, "")}/`;
  if (!value.includes(marker)) return value;
  return value.replace(marker, `/${virtualMountPath.replace(/^\/+|\/+$/g, "")}/`);
}
