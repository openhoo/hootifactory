/**
 * pacman `vercmp` — compare two `[epoch:]version[-pkgrel]` strings the way
 * libalpm does, so the sync DB exposes the single CANONICAL (highest) version
 * per package name (pacman keys its sync cache by name, so duplicate-name
 * entries would make selection non-deterministic).
 *
 * The algorithm mirrors alpm's `rpmvercmp`/`alpm_pkg_vercmp`:
 *   1. Compare epochs numerically (a missing epoch is 0).
 *   2. Compare the versions block-by-block, where a block is a maximal run of
 *      digits or of letters. Skipping the separators between blocks is itself
 *      decisive: when the sides skip different numbers of separators, the side
 *      with the LONGER separator run is newer ("1.0~rc1" > "1.0rc1"). Numeric
 *      blocks always outrank alpha blocks; numeric blocks compare as integers
 *      (leading zeros stripped); alpha blocks compare lexically. When one side
 *      runs out, the raw next character decides: an alpha leftover loses
 *      ("1.5b" < "1.5"), any other leftover wins ("1.5.a" > "1.5").
 *   3. Compare pkgrel the same way, but only when BOTH versions carry one —
 *      a version without pkgrel equals its rel-suffixed twin.
 */

function splitEpoch(v: string): { epoch: number; rest: string } {
  const colon = v.indexOf(":");
  if (colon < 0) return { epoch: 0, rest: v };
  const head = v.slice(0, colon);
  if (head.length > 0 && /^[0-9]+$/.test(head)) {
    return { epoch: Number.parseInt(head, 10), rest: v.slice(colon + 1) };
  }
  return { epoch: 0, rest: v };
}

function splitPkgrel(v: string): { ver: string; rel: string | null } {
  const dash = v.lastIndexOf("-");
  if (dash < 0) return { ver: v, rel: null };
  return { ver: v.slice(0, dash), rel: v.slice(dash + 1) };
}

const isDigit = (c: string): boolean => c >= "0" && c <= "9";
const isAlpha = (c: string): boolean => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");

/** Compare two raw version segments (no epoch, no pkgrel) like rpmvercmp. */
function rawVerCmp(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    // Skip any run of non-alphanumeric separators on both sides. The runs are
    // themselves decisive: rpmvercmp stops here when their lengths differ and
    // the side with the LONGER separator run is newer ("2___a" > "2_a").
    const aSep = i;
    const bSep = j;
    while (i < a.length && !isDigit(a[i] as string) && !isAlpha(a[i] as string)) i += 1;
    while (j < b.length && !isDigit(b[j] as string) && !isAlpha(b[j] as string)) j += 1;
    if (i - aSep !== j - bSep) return i - aSep < j - bSep ? -1 : 1;
    // One side ran out of characters: settle below on the RAW positions.
    if (i >= a.length || j >= b.length) break;

    const aDigit = isDigit(a[i] as string);
    const bDigit = isDigit(b[j] as string);
    // A numeric block always outranks an alpha block.
    if (aDigit !== bDigit) return aDigit ? 1 : -1;

    let aSeg = "";
    let bSeg = "";
    if (aDigit) {
      while (i < a.length && isDigit(a[i] as string)) aSeg += a[i++];
      while (j < b.length && isDigit(b[j] as string)) bSeg += b[j++];
      const an = aSeg.replace(/^0+/, "");
      const bn = bSeg.replace(/^0+/, "");
      if (an.length !== bn.length) return an.length > bn.length ? 1 : -1;
      if (an !== bn) return an > bn ? 1 : -1;
    } else {
      while (i < a.length && isAlpha(a[i] as string)) aSeg += a[i++];
      while (j < b.length && isAlpha(b[j] as string)) bSeg += b[j++];
      if (aSeg !== bSeg) return aSeg > bSeg ? 1 : -1;
    }
  }
  // rpmvercmp's final showdown tests the RAW next character: a leftover that
  // starts with a letter loses to having run out ("1.5b" < "1.5"), while any
  // other leftover — digit or separator prefix — wins ("1.5.a" > "1.5"). Both
  // sides exhausted with equal separator runs also lands here (-1), the same
  // asymmetry libalpm ships.
  const aLeft = i < a.length;
  const bLeft = j < b.length;
  if ((!aLeft && !(bLeft && isAlpha(b[j] as string))) || (aLeft && isAlpha(a[i] as string))) {
    return -1;
  }
  return 1;
}

/** -1 / 0 / 1 for `a` < / == / > `b` under pacman version ordering. */
export function archVercmp(a: string, b: string): number {
  if (a === b) return 0;
  const ea = splitEpoch(a);
  const eb = splitEpoch(b);
  if (ea.epoch !== eb.epoch) return ea.epoch > eb.epoch ? 1 : -1;
  const pa = splitPkgrel(ea.rest);
  const pb = splitPkgrel(eb.rest);
  const verCmp = rawVerCmp(pa.ver, pb.ver);
  if (verCmp !== 0) return verCmp;
  // Equal version: libalpm compares pkgrel only when BOTH versions carry one,
  // so a version without pkgrel equals its rel-suffixed twin ("1.5" == "1.5-1").
  if (pa.rel === null || pb.rel === null) return 0;
  return rawVerCmp(pa.rel, pb.rel);
}
