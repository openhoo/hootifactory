/**
 * Adapter-facing building blocks shared by the protocol adapters in the sibling
 * `registry-*` packages. Everything here is deduplicated out of real
 * per-ecosystem implementations; the wire formats stay in the adapters.
 */
import { Errors } from "@hootifactory/core";
import type { RegistryPackageVersionRow } from "./data";

export { requireLiveRegistryVersion, requireRegistryPackage } from "./helpers";

/**
 * Parse one pagination/window integer for virtual-search fan-out: missing query
 * params fall back, present-but-invalid values reject the whole request.
 */
export function boundedSearchInteger(
  value: string | null,
  opts: { fallback: number; min: number; max: number },
): number {
  if (value === null) return opts.fallback;
  const parsed = Number(value ?? opts.fallback);
  if (
    !Number.isFinite(parsed) ||
    !Number.isInteger(parsed) ||
    parsed < opts.min ||
    parsed > opts.max
  ) {
    throw Errors.paginationNumberInvalid();
  }
  return parsed;
}

/** Read two bounded window integers (e.g. `skip`/`take`) off the request URL. */
export function searchWindow(
  req: Request,
  first: { name: string; fallback: number; min: number; max: number },
  second: { name: string; fallback: number; min: number; max: number },
): [number, number] {
  const url = new URL(req.url);
  return [
    boundedSearchInteger(url.searchParams.get(first.name), first),
    boundedSearchInteger(url.searchParams.get(second.name), second),
  ];
}

/**
 * The member-page request every virtual-search merger issues: same method and
 * headers as the incoming request, window reset to page zero at member size.
 */
export function memberSearchRequest(
  req: Request,
  pageParam: string,
  sizeParam: string,
  memberSize: number,
): Request {
  const url = new URL(req.url);
  url.searchParams.set(pageParam, "0");
  url.searchParams.set(sizeParam, String(memberSize));
  return new Request(url.toString(), { method: req.method, headers: req.headers });
}

/**
 * Merge member search bodies: drop unidentifiable items, dedupe across members
 * by `keyOf` identity (null key drops the item), keep member order, then slice
 * the requested window. `total` counts pre-slice so clients can page further.
 */
export function mergeSearchBodies<Body, Item>(
  bodies: Iterable<Body | null>,
  window: { offset: number; limit: number },
  opts: {
    itemsOf: (body: Body | null) => Iterable<Item> | null | undefined;
    keyOf: (item: Item) => string | null;
  },
): { items: Item[]; total: number } {
  const seen = new Set<string>();
  const items: Item[] = [];
  for (const body of bodies) {
    for (const item of opts.itemsOf(body) ?? []) {
      const key = opts.keyOf(item);
      if (key === null || seen.has(key)) continue;
      seen.add(key);
      items.push(item);
    }
  }
  return { items: items.slice(window.offset, window.offset + window.limit), total: items.length };
}

/** A version row whose raw metadata blob has been decoded to `Metadata`. */
export type StoredVersionRow<Metadata> = Omit<RegistryPackageVersionRow, "metadata"> & {
  metadata: Metadata;
};

/**
 * Parse stored version rows for wire rendering: decode each metadata blob,
 * dropping rows that fail to parse or are unlisted (unless `includeUnlisted`),
 * optionally sorted ascending by version.
 */
export function storedVersionRows<Metadata>(
  rows: RegistryPackageVersionRow[],
  parse: (metadata: unknown) => Metadata | null,
  opts: { compare?: (a: string, b: string) => number; includeUnlisted?: boolean } = {},
): StoredVersionRow<Metadata>[] {
  const compare = opts.compare;
  const parsed = rows.flatMap((row) => {
    const metadata = parse(row.metadata);
    if (!metadata) return [];
    if (!opts.includeUnlisted && isUnlisted(metadata)) return [];
    return [{ ...row, metadata }];
  });
  if (compare) parsed.sort((a, b) => compare(a.version, b.version));
  return parsed;
}

/** NuGet-family metadata marks rows as delisted with an explicit `listed: false`. */
function isUnlisted(metadata: unknown): boolean {
  if (typeof metadata !== "object" || metadata === null || !("listed" in metadata)) {
    return false;
  }
  return metadata.listed === false;
}
