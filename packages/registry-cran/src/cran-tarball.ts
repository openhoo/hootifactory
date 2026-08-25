import { createGunzip } from "node:zlib";
import { probeTarMember } from "@hootifactory/registry";
import { parseControlFields } from "./control-stanza";

/**
 * Minimal reader for a CRAN source package (`<pkg>_<version>.tar.gz`, a gzipped
 * USTAR tar). A source package's top directory is the package name and carries a
 * `DESCRIPTION` control file; we only need that member, so the reader walks
 * 512-byte tar headers and returns the first top-level `DESCRIPTION` entry. No
 * external tar dependency — only node:zlib.
 *
 * The gzip is decompressed as a STREAM (`createGunzip`) and decompression is
 * aborted the moment the top-level `<pkg>/DESCRIPTION` member has been fully read.
 * This means we only ever materialize the tar PREFIX up to (and including) the
 * DESCRIPTION — typically a few hundred bytes — never the whole package. A real
 * CRAN source package whose *uncompressed* tar exceeds the bomb cap (datasets,
 * vignettes, large C/Fortran source) therefore still publishes, while a
 * decompression bomb is rejected once the consumed prefix crosses the cap before
 * any DESCRIPTION is found.
 */

/**
 * Cap on the DECOMPRESSED PREFIX we will consume while hunting for the DESCRIPTION
 * member. A valid source package roots everything under `<pkg>/` and emits its
 * DESCRIPTION at (or very near) the front of the tar, so the bytes preceding it
 * are tiny; 4 MiB is a generous ceiling for that prefix. Because we abort once
 * DESCRIPTION is read (or once this cap is crossed), a decompression bomb can
 * never expand unbounded in RAM and stall the single Bun event loop — and, unlike
 * a whole-tar cap, this bound does NOT also limit the total package size.
 */
const MAX_CRAN_PREFIX_BYTES = 4 * 1024 * 1024;

/** A top-level `<top>/DESCRIPTION` member: its bytes and its top directory name. */
interface DescriptionEntry {
  top: string;
  bytes: Uint8Array;
}

/** Outcome of probing the decompressed-so-far tar prefix. */
type ProbeResult =
  | { kind: "found"; entry: DescriptionEntry }
  | { kind: "absent" } // a zero block / unparseable header => no top-level DESCRIPTION here
  | { kind: "need-more" }; // ran out of buffered bytes mid-entry; await more

/**
 * Walk the tar headers in `tar` (a decompressed prefix that may be incomplete)
 * looking for the first member whose path is `<top>/DESCRIPTION`. Only a top-level
 * DESCRIPTION (exactly one path segment before the filename) is accepted so a
 * nested `inst/.../DESCRIPTION` cannot be mistaken for it. The top directory name
 * is returned so the caller can verify it matches `Package:`. Returns `need-more`
 * when the buffered prefix is truncated mid-header/mid-data (the caller feeds more
 * decompressed bytes and re-probes), and `absent` once a terminator is reached.
 */
function probeDescription(tar: Uint8Array): ProbeResult {
  let topDir = "";
  const probe = probeTarMember(tar, ({ path }) => {
    const segments = path.split("/");
    const [top, leaf] = segments;
    const matches = segments.length === 2 && Boolean(top) && leaf === "DESCRIPTION";
    if (matches) topDir = top as string;
    return matches;
  });
  if (probe.kind === "found") {
    return { kind: "found", entry: { top: topDir, bytes: probe.member.data } };
  }
  return probe;
}

/** A gunzipped source package's `DESCRIPTION`: its text and its root directory name. */
export interface CranDescription {
  /** The top-level directory the DESCRIPTION lived under (the claimed package root). */
  top: string;
  /**
   * DESCRIPTION decoded to Unicode: a declared legacy `Encoding:` (latin1 & co)
   * is honored during decoding and its stale declaration stripped from the text.
   */
  text: string;
}

/**
 * Stream-gunzip a `.tar.gz` source package and return its top-level `DESCRIPTION`
 * text plus the root directory it came from, or `null` if absent, undecompressable,
 * or not reached before the prefix cap. Decompression stops as soon as the
 * DESCRIPTION member is read (or the cap is crossed), so the whole package is never
 * materialized.
 */
export function extractCranDescription(archive: Uint8Array): Promise<CranDescription | null> {
  return new Promise((resolve) => {
    const gunzip = createGunzip();
    const chunks: Uint8Array[] = [];
    let consumed = 0;
    let settled = false;

    const settle = (value: CranDescription | null) => {
      if (settled) return;
      settled = true;
      // Stop decompressing immediately; we either found DESCRIPTION, hit the cap,
      // or the stream errored. Destroying may emit a late "error"/"close", which
      // the `settled` guard ignores.
      gunzip.destroy();
      resolve(value);
    };

    gunzip.on("data", (chunk: Uint8Array) => {
      if (settled) return;
      chunks.push(chunk);
      consumed += chunk.length;
      const tar = chunks.length === 1 ? chunk : concatChunks(chunks, consumed);
      const probe = probeDescription(tar);
      if (probe.kind === "found") {
        settle({ top: probe.entry.top, text: decodeDescriptionText(probe.entry.bytes) });
        return;
      }
      if (probe.kind === "absent") {
        settle(null);
        return;
      }
      // need-more: keep accumulating unless we have exceeded the prefix budget
      // without yet locating the DESCRIPTION (bomb / DESCRIPTION-too-deep).
      if (consumed > MAX_CRAN_PREFIX_BYTES) settle(null);
    });
    gunzip.on("error", () => settle(null));
    gunzip.on("end", () => settle(null));
    gunzip.on("close", () => settle(null));

    gunzip.end(archive);
  });
}

/** Concatenate accumulated chunks into one contiguous buffer of `total` bytes. */
function concatChunks(chunks: Uint8Array[], total: number): Uint8Array {
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/**
 * DESCRIPTION `Encoding:` declarations we can transcode, normalized to bare
 * lowercase alphanumerics and mapped to pre-built decoders. Only the latin1
 * family is covered — by far the most common legacy declaration, and the one
 * set of labels this runtime's TextDecoder implements (R's `latin1` is decoded
 * as windows-1252 because that is what the label standardly means: the
 * printable CP1252 range). Any other declared encoding keeps the plain UTF-8
 * decode rather than failing the publish outright.
 */
const LEGACY_DECODERS: Record<string, TextDecoder> = {
  latin1: new TextDecoder("windows-1252"),
  iso88591: new TextDecoder("windows-1252"),
  cp1252: new TextDecoder("windows-1252"),
  windows1252: new TextDecoder("windows-1252"),
};

/**
 * Decode a raw DESCRIPTION member to Unicode. Legacy packages may declare a
 * non-UTF-8 `Encoding:` (Writing R Extensions §1.1.1); decoding those bytes as
 * UTF-8 would silently turn every non-ASCII sequence into U+FFFD mojibake that
 * then gets persisted in controlFields and re-served in PACKAGES. So decode as
 * UTF-8 first, inspect the declared encoding, and re-decode with the matching
 * legacy decoder when one applies. The transcoded text no longer IS latin1,
 * so its stale declaration is stripped — re-emitting `Encoding: latin1` beside
 * UTF-8 bytes would make R clients misread the stanza all over again.
 */
function decodeDescriptionText(bytes: Uint8Array): string {
  const text = new TextDecoder().decode(bytes);
  const declared = parseControlFields(text)
    .Encoding?.replace(/[^a-zA-Z0-9]/g, "")
    .toLowerCase();
  const decoder = declared === undefined ? undefined : LEGACY_DECODERS[declared];
  if (decoder === undefined) return text;
  return stripEncodingField(decoder.decode(bytes));
}

/**
 * Drop the `Encoding:` field (and any of its continuation lines) from the
 * first stanza of a control text, mirroring parseControlFields' stanza rules
 * so the removed lines are exactly the ones it folded into that field.
 * Content past the blank line terminating the stanza is preserved verbatim.
 */
function stripEncodingField(text: string): string {
  const kept: string[] = [];
  let firstStanza = true;
  let skipContinuations = false;
  for (const line of text.split("\n")) {
    if (firstStanza) {
      const raw = line.endsWith("\r") ? line.slice(0, -1) : line;
      if (raw.trim() === "") {
        firstStanza = false;
      } else if (/^encoding[ \t]*:/i.test(raw)) {
        skipContinuations = true;
        continue;
      } else if (skipContinuations && (raw[0] === " " || raw[0] === "\t")) {
        continue;
      } else {
        skipContinuations = false;
      }
    }
    kept.push(line);
  }
  return kept.join("\n");
}
