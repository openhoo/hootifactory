import { Sha256HexSchema, z } from "@hootifactory/registry";
import { PuppetMetadataSchema, parsePuppetSlug } from "./puppet-validation";

/** The host of a configured upstream Forge base, or null if it is not a URL. */
export function puppetUpstreamHost(upstreamBase: string): string | null {
  try {
    return new URL(upstreamBase).host;
  } catch {
    return null;
  }
}

/** The upstream module-JSON URL for a slug, e.g. `<base>/v3/modules/<owner>-<name>`. */
export function puppetUpstreamModuleUrl(upstreamBase: string, slug: string): string {
  return `${upstreamBase.replace(/\/$/, "")}/v3/modules/${slug}`;
}

/** Whether an upstream-advertised file URL stays on the configured upstream host. */
export function isPuppetFileUrlOnUpstreamHost(fileUrl: string, upstreamHost: string): boolean {
  try {
    return new URL(fileUrl).host === upstreamHost;
  } catch {
    return false;
  }
}

/**
 * Resolve an upstream `file_uri` (often a host-relative path like
 * `/v3/files/x.tar.gz`) against the upstream base into an absolute URL.
 */
export function resolvePuppetFileUrl(upstreamBase: string, fileUri: string): string | null {
  try {
    return new URL(fileUri, upstreamBase).toString();
  } catch {
    return null;
  }
}

/** The relevant fields of an upstream release object on the module JSON. */
const PuppetUpstreamReleaseSchema = z.looseObject({
  version: z.string().min(1).max(256),
  metadata: PuppetMetadataSchema.optional(),
  file_uri: z.string().min(1).max(2048).optional(),
  file_sha256: Sha256HexSchema.optional(),
});

export type PuppetUpstreamRelease = z.output<typeof PuppetUpstreamReleaseSchema>;

const PuppetUpstreamModuleSchema = z.looseObject({
  slug: z.string().min(1).max(256),
  // Validated per element in parsePuppetUpstreamModule so one malformed
  // upstream release cannot abort mirroring of the entire module.
  current_release: z.unknown().optional(),
  releases: z.array(z.unknown()).max(5000).optional(),
});

export interface ParsedPuppetUpstreamModule {
  owner: string;
  name: string;
  slug: string;
  releases: PuppetUpstreamRelease[];
}

/**
 * Parse an upstream module JSON document into the owner/name and the (deduped)
 * set of releases to mirror. Releases are validated individually: malformed
 * entries are dropped instead of failing the whole document, and an invalid
 * `current_release` is ignored. `current_release` is folded in so a module
 * whose `releases` summaries lack `file_uri` still mirrors at least its
 * current release; when both carry the same version, the entry with a
 * mirrorable `file_uri` wins. Returns null when the document is not a
 * recognizable module.
 */
export function parsePuppetUpstreamModule(value: unknown): ParsedPuppetUpstreamModule | null {
  const parsed = PuppetUpstreamModuleSchema.safeParse(value);
  if (!parsed.success) return null;
  const slug = parsePuppetSlug(parsed.data.slug);
  if (!slug) return null;
  const byVersion = new Map<string, PuppetUpstreamRelease>();
  const current = PuppetUpstreamReleaseSchema.safeParse(parsed.data.current_release);
  if (current.success && current.data) {
    byVersion.set(current.data.version, current.data);
  }
  for (const release of parsed.data.releases ?? []) {
    const candidate = PuppetUpstreamReleaseSchema.safeParse(release);
    if (!candidate.success) continue;
    const existing = byVersion.get(candidate.data.version);
    // Prefer the entry that can actually be mirrored when versions collide:
    // a field-poorer `current_release` summary must not displace a `releases[]`
    // entry carrying `file_uri`.
    if (!existing || (!existing.file_uri && candidate.data.file_uri)) {
      byVersion.set(candidate.data.version, candidate.data);
    }
  }
  return {
    owner: slug.owner,
    name: slug.name,
    slug: slug.slug,
    releases: [...byVersion.values()],
  };
}
