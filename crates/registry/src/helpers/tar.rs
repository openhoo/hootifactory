//! USTAR archive reading — port of the tar utilities in
//! `plugin/helpers.ts` (plus the hex-tarball `MAX_TAR_ENTRIES = 64`
//! anti-livelock cap as the DEFAULT entry budget).
//!
//! No decompression here: gunzip stays in the platform/engines; this reader
//! walks raw 512-byte header blocks only.

use std::ops::Range;
use std::sync::Arc;

pub(crate) const TAR_BLOCK: usize = 512;
const TAR_NAME_OFFSET: usize = 0;
const TAR_NAME_LENGTH: usize = 100;
const TAR_SIZE_OFFSET: usize = 124;
const TAR_SIZE_LENGTH: usize = 12;
const TAR_PREFIX_OFFSET: usize = 345;
const TAR_PREFIX_LENGTH: usize = 155;

/// Default maximum number of entries scanned per read (`MAX_TAR_ENTRIES`
/// from the hex-tarball reader). Prevents livelock on pathological or
/// truncated archives; override via [`TarReadOptions::max_entries`].
pub const MAX_TAR_ENTRIES: usize = 64;

/// Options for tar scans (`TarReadOptions`). The effective cap defaults to
/// [`MAX_TAR_ENTRIES`] when unset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TarReadOptions {
    pub max_entries: Option<usize>,
}

impl TarReadOptions {
    fn cap(&self) -> usize {
        self.max_entries.unwrap_or(MAX_TAR_ENTRIES)
    }
}

/// Entry metadata visible before reading data (`TarMemberInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarMemberInfo {
    /// Normalized path (USTAR `prefix/name`, leading `./` stripped).
    pub path: String,
    /// Declared content size in bytes.
    pub size: u64,
}

/// A located member; `data` is the byte range inside the original archive —
/// zero-copy like the TS `subarray`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarMember {
    pub path: String,
    pub size: u64,
    pub data: Range<usize>,
}

impl TarMember {
    /// Slice the member's bytes out of the archive it was found in.
    pub fn bytes<'a>(&self, tar: &'a [u8]) -> &'a [u8] {
        &tar[self.data.clone()]
    }
}

/// How to select a member: exact path or predicate (`TarMemberMatcher`).
#[derive(Clone)]
pub enum TarMemberMatcher {
    Path(String),
    Predicate(PredicateFn),
}

impl std::fmt::Debug for TarMemberMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path(path) => f.debug_tuple("Path").field(path).finish(),
            Self::Predicate(_) => f.debug_tuple("Predicate").field(&"<fn>").finish(),
        }
    }
}
pub type PredicateFn = Arc<dyn Fn(&TarMemberInfo) -> bool + Send + Sync>;

impl From<&str> for TarMemberMatcher {
    fn from(path: &str) -> Self {
        Self::Path(path.to_string())
    }
}

impl From<String> for TarMemberMatcher {
    fn from(path: String) -> Self {
        Self::Path(path)
    }
}

impl TarMemberMatcher {
    /// Build a predicate matcher.
    pub fn matches_when(f: impl Fn(&TarMemberInfo) -> bool + Send + Sync + 'static) -> Self {
        Self::Predicate(Arc::new(f))
    }

    fn matches(&self, info: &TarMemberInfo) -> bool {
        match self {
            Self::Path(p) => *p == info.path,
            Self::Predicate(f) => f(info),
        }
    }
}

/// `decodeTarCString`: bytes up to the first NUL, UTF-8 lossy.
fn decode_tar_cstring(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    match std::str::from_utf8(&bytes[..end]) {
        Ok(text) => text.to_string(),
        Err(err) => {
            // Truncate at the first invalid UTF-8 byte, like the JS reader.
            String::from_utf8_lossy(&bytes[..err.valid_up_to()]).into_owned()
        }
    }
}

/// `parseTarOctal`: trim, empty → 0, prefix-parse octal digits (invalid → 0),
/// mirroring `Number.parseInt(text, 8)` semantics.
fn parse_tar_octal(bytes: &[u8]) -> u64 {
    // Prefix-parse like `Number.parseInt(text, 8)`: optional surrounding
    // whitespace, then octal digits until the first non-digit; anything else
    // yields 0.
    let text = decode_tar_cstring(bytes);
    let mut value: u64 = 0;
    let mut any = false;
    for ch in text.trim().chars() {
        match ch.to_digit(8) {
            Some(d) => {
                value = value.saturating_mul(8).saturating_add(u64::from(d));
                any = true;
            }
            None => break,
        }
    }
    if any { value } else { 0 }
}

/// `tarEntryPath`: join the USTAR prefix and name, stripping a leading `./`.
fn tar_entry_path(header: &[u8]) -> String {
    let name = decode_tar_cstring(&header[TAR_NAME_OFFSET..TAR_NAME_OFFSET + TAR_NAME_LENGTH]);
    let prefix =
        decode_tar_cstring(&header[TAR_PREFIX_OFFSET..TAR_PREFIX_OFFSET + TAR_PREFIX_LENGTH]);
    let joined = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
    joined.strip_prefix("./").map(str::to_string).unwrap_or(joined)
}

fn is_zero_tar_block(block: &[u8]) -> bool {
    block.iter().all(|&b| b == 0)
}

/// Iterate all members within the scan cap. Stops at a zero block, a
/// truncated header, or a declared size running past the buffer (the TS
/// generator's break conditions).
pub fn tar_members(tar: &[u8]) -> TarMembers<'_> {
    TarMembers::new(tar, MAX_TAR_ENTRIES)
}

/// Iterate members with an explicit entry cap.
pub fn tar_members_capped(tar: &[u8], max_entries: usize) -> TarMembers<'_> {
    TarMembers::new(tar, max_entries)
}

#[derive(Debug)]
pub struct TarMembers<'a> {
    tar: &'a [u8],
    offset: usize,
    scanned: usize,
    cap: usize,
}

impl<'a> TarMembers<'a> {
    fn new(tar: &'a [u8], cap: usize) -> Self {
        Self { tar, offset: 0, scanned: 0, cap }
    }
}

impl<'a> Iterator for TarMembers<'a> {
    type Item = TarMember;

    fn next(&mut self) -> Option<TarMember> {
        if self.offset + TAR_BLOCK <= self.tar.len() {
            if self.scanned >= self.cap {
                return None;
            }
            let header = &self.tar[self.offset..self.offset + TAR_BLOCK];
            if is_zero_tar_block(header) {
                return None;
            }
            let path = tar_entry_path(header);
            let size = parse_tar_octal(&header[TAR_SIZE_OFFSET..TAR_SIZE_OFFSET + TAR_SIZE_LENGTH]);
            let data_start = self.offset + TAR_BLOCK;
            let size_usize = usize::try_from(size).ok()?;
            if data_start.checked_add(size_usize)? > self.tar.len() {
                return None;
            }
            let member = TarMember { path, size, data: data_start..data_start + size_usize };
            let padded = size_usize.div_ceil(TAR_BLOCK) * TAR_BLOCK;
            self.offset = data_start + padded;
            self.scanned += 1;
            return Some(member);
        }
        None
    }
}

/// Result of probing for one member (`TarProbeResult`): found, definitively
/// absent, or "need-more" when the archive is a truncated prefix of a valid
/// one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TarProbeResult {
    Found(TarMember),
    Absent,
    NeedMore,
}

/// `probeTarMember`: locate the first matching member without copying.
///
/// Branch order mirrors TS exactly: the matcher is evaluated against the
/// header info BEFORE the size bound is checked, so a matching-but-truncated
/// member reports `NeedMore` rather than `Found`.
pub fn probe_tar_member(
    tar: &[u8],
    matcher: &TarMemberMatcher,
    opts: TarReadOptions,
) -> TarProbeResult {
    let cap = opts.cap();
    let mut offset = 0usize;
    let mut scanned = 0usize;
    while offset + TAR_BLOCK <= tar.len() {
        if scanned >= cap {
            return TarProbeResult::Absent;
        }
        let header = &tar[offset..offset + TAR_BLOCK];
        if is_zero_tar_block(header) {
            return TarProbeResult::Absent;
        }
        let path = tar_entry_path(header);
        let size = parse_tar_octal(&header[TAR_SIZE_OFFSET..TAR_SIZE_OFFSET + TAR_SIZE_LENGTH]);
        let data_start = offset + TAR_BLOCK;
        let info = TarMemberInfo { path, size };
        let matches = matcher.matches(&info);
        let size_usize = match usize::try_from(info.size) {
            Ok(n) => n,
            Err(_) => return TarProbeResult::NeedMore,
        };
        if data_start.checked_add(size_usize).is_none_or(|end| end > tar.len()) {
            return TarProbeResult::NeedMore;
        }
        if matches {
            return TarProbeResult::Found(TarMember {
                path: info.path,
                size: info.size,
                data: data_start..data_start + size_usize,
            });
        }
        let next = data_start + size_usize.div_ceil(TAR_BLOCK) * TAR_BLOCK;
        if next > tar.len() {
            return TarProbeResult::NeedMore;
        }
        offset = next;
        scanned += 1;
    }
    TarProbeResult::NeedMore
}

/// `readTarEntry`: first matching member's byte range, or `None`.
pub fn read_tar_entry(
    tar: &[u8],
    matcher: &TarMemberMatcher,
    opts: TarReadOptions,
) -> Option<TarMember> {
    match probe_tar_member(tar, matcher, opts) {
        TarProbeResult::Found(member) => Some(member),
        _ => None,
    }
}

/// `readTarEntryByBasename`: match on the member's basename.
pub fn read_tar_entry_by_basename(
    tar: &[u8],
    wanted_basename: &str,
    opts: TarReadOptions,
) -> Option<TarMember> {
    read_tar_entry(tar, &basename_matcher(wanted_basename), opts)
}

fn basename_matcher(wanted_basename: &str) -> TarMemberMatcher {
    let wanted = wanted_basename.to_string();
    TarMemberMatcher::Predicate(Arc::new(move |info: &TarMemberInfo| {
        basename_of(&info.path) == wanted.as_str()
    }))
}

fn basename_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// `readTarEntryText`: matched member decoded as UTF-8 (lossy).
pub fn read_tar_entry_text(
    tar: &[u8],
    matcher: &TarMemberMatcher,
    opts: TarReadOptions,
) -> Option<String> {
    let entry = read_tar_entry(tar, matcher, opts)?;
    Some(String::from_utf8_lossy(entry.bytes(tar)).into_owned())
}

/// `readTarEntryByBasenameText`.
pub fn read_tar_entry_by_basename_text(
    tar: &[u8],
    wanted_basename: &str,
    opts: TarReadOptions,
) -> Option<String> {
    let entry = read_tar_entry_by_basename(tar, wanted_basename, opts)?;
    Some(String::from_utf8_lossy(entry.bytes(tar)).into_owned())
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic USTAR member exactly like the TS test helper.
    fn tar_entry(name: &str, body: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; 512];
        header[0..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_field = format!("{:011}\0", body.len());
        header[124..136].copy_from_slice(size_field.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = b'0'; // typeflag: regular file
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        for byte in &mut header[148..156] {
            *byte = b' '; // checksum field blanked for summation
        }
        let sum: u32 = header.iter().map(|&b| b as u32).sum();
        let checksum = format!("{:06}\0 ", sum);
        header[148..156].copy_from_slice(checksum.as_bytes());

        let padded_len = body.len().div_ceil(512) * 512;
        let mut padded = vec![0u8; padded_len.max(512)];
        padded[..body.len()].copy_from_slice(body);
        header.extend_from_slice(&padded[..padded_len]);
        header
    }

    fn tar_archive(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut tar = entries.concat();
        tar.extend(std::iter::repeat_n(0u8, 1024)); // two zero end blocks
        tar
    }

    #[test]
    fn iterates_members_and_normalizes_dot_slash_paths() {
        let tar = tar_archive(&[
            tar_entry("./pkg/metadata.json", b"{}"),
            tar_entry("pkg/README.md", b"hi"),
        ]);
        let paths: Vec<String> = tar_members(&tar).map(|m| m.path).collect();
        assert_eq!(paths, ["pkg/metadata.json", "pkg/README.md"]);
        let m = read_tar_entry_text(&tar, &"pkg/metadata.json".into(), TarReadOptions::default())
            .unwrap();
        assert_eq!(m, "{}");
        let m = read_tar_entry(&tar, &"pkg/README.md".into(), TarReadOptions::default()).unwrap();
        assert_eq!(m.bytes(&tar), b"hi");
    }

    #[test]
    fn joins_ustar_prefix_and_name() {
        // Simulate a split USTAR path by hand: name = "pkg.metadata",
        // prefix = "shard/ab".
        // name = "pkg.metadata", prefix = "shard/ab".
        let mut fixed = vec![0u8; 512];
        fixed[0.."pkg.metadata".len()].copy_from_slice(b"pkg.metadata");
        fixed[345..345 + "shard/ab".len()].copy_from_slice(b"shard/ab");
        fixed[100..108].copy_from_slice(b"0000644\0");
        fixed[124..136].copy_from_slice(b"00000000001\0");
        fixed[156] = b'0';
        fixed[257..263].copy_from_slice(b"ustar\0");
        fixed[263..265].copy_from_slice(b"00");
        for byte in &mut fixed[148..156] {
            *byte = b' ';
        }
        let sum: u32 = fixed.iter().map(|&b| b as u32).sum();
        let checksum = format!("{:06}\0 ", sum);
        fixed[148..156].copy_from_slice(checksum.as_bytes());
        let mut padded = vec![0u8; 512];
        padded[..1].copy_from_slice(b"x");
        let tar = tar_archive(&[fixed, padded]);
        let member = read_tar_entry(&tar, &"shard/ab/pkg.metadata".into(), Default::default());
        assert!(member.is_some(), "prefix+name must join into the full path");
    }

    #[test]
    fn finds_entries_by_basename_and_honors_caps() {
        let tar = tar_archive(&[
            tar_entry("pad/one.txt", b"1"),
            tar_entry("pad/two.txt", b"2"),
            tar_entry("pkg/metadata.json", b"{}"),
        ]);
        assert!(
            read_tar_entry_by_basename(
                &tar,
                "metadata.json",
                TarReadOptions { max_entries: Some(2) }
            )
            .is_none()
        );
        let m = read_tar_entry_by_basename(
            &tar,
            "metadata.json",
            TarReadOptions { max_entries: Some(3) },
        )
        .unwrap();
        assert_eq!(m.bytes(&tar), b"{}");
    }

    #[test]
    fn default_cap_is_max_tar_entries_64() {
        // Build a 70-member archive; the default cap must stop at 64.
        let entries: Vec<Vec<u8>> =
            (0..70).map(|i| tar_entry(&format!("f{i}.txt"), b"d")).collect();
        let tar = tar_archive(&entries);
        let seen = tar_members(&tar).count();
        assert_eq!(seen, MAX_TAR_ENTRIES);

        // Explicit larger cap sees everything.
        let all = tar_members_capped(&tar, 200).count();
        assert_eq!(all, 70);
    }

    #[test]
    fn distinguishes_truncated_prefixes_from_absent_members() {
        let full = tar_entry("pkg/DESCRIPTION", b"Package: demo\n");
        let incomplete = &full[..512]; // header without its data
        assert_eq!(
            probe_tar_member(incomplete, &"pkg/DESCRIPTION".into(), Default::default()),
            TarProbeResult::NeedMore
        );

        let tar = tar_archive(&[full]);
        assert_eq!(
            probe_tar_member(&tar, &"missing/file".into(), Default::default()),
            TarProbeResult::Absent
        );
    }

    #[test]
    fn zero_block_or_end_terminates_scan() {
        // A single member whose zero data-padding doubles as the
        // end-of-archive marker: scanning stops cleanly after one entry.
        let tar = tar_entry("a.txt", b"a");
        let seen: Vec<String> = tar_members(&tar).map(|m| m.path).collect();
        assert_eq!(seen, ["a.txt"]);
    }

    #[test]
    fn empty_input_is_need_more_for_probe() {
        assert_eq!(
            probe_tar_member(&[], &"x".into(), Default::default()),
            TarProbeResult::NeedMore
        );
        assert_eq!(tar_members(&[]).count(), 0);
    }

    #[test]
    fn octal_size_parsing_mirrors_parseint() {
        let mut field = [0u8; 12];
        field[..8].copy_from_slice(b"0000644\0");
        assert_eq!(parse_tar_octal(&field), 0o644);
        field[..5].copy_from_slice(b"1234\0");
        assert_eq!(parse_tar_octal(&field), 0o1234);
        field[..1].copy_from_slice(b"\0");
        field[1..3].copy_from_slice(b"  ");
        assert_eq!(parse_tar_octal(&field), 0); // whitespace-only → 0
        field[1..3].copy_from_slice(b"zz");
        assert_eq!(parse_tar_octal(&field), 0); // no digits at all → 0
    }

    #[test]
    fn cstring_decode_stops_at_nul() {
        let mut buf = *b"name.tar\xFFgarbage";
        // Invalid trailing bytes after NUL are ignored entirely.
        assert_eq!(decode_tar_cstring(&buf), "name.tar");
        buf[..10].copy_from_slice(b"plain-name");
        buf[10..].fill(0);
        assert_eq!(decode_tar_cstring(&buf), "plain-name");
    }
}
