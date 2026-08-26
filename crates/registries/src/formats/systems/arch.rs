//! Arch Linux / pacman repository — port of `packages/registry-arch/src`
//! (`arch-adapter.ts`, `arch-validation.ts`, `arch-vercmp.ts`, `arch-db.ts`,
//! `pkg-parse.ts`, `arch-publish.ts`, `arch-publish-lifecycle.ts`,
//! `aur-rpc.ts`).
//!
//! Serves a deterministic sync database (`<repo>.db` and `<repo>.db.tar.gz`)
//! regenerated from the live package versions, serves the
//! `.pkg.tar.{zst,xz}` package blobs, accepts publish via `PUT` of a package,
//! and exposes an AUR-style `GET /rpc/?type=info` endpoint. Only the
//! `virtualizable` capability is honest: proxy creation requires proxyIngest.
//!
//! Deviations from TS (documented):
//! - Publish bodies buffer through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` (413 beyond) instead of an unbounded
//!   `req.arrayBuffer()`; status codes and bodies are unchanged.
//! - The frozen dependency set carries no zstd decoder, so a zstd-compressed
//!   package reports `unsupported_compression` exactly like an xz one: identity
//!   falls back to the canonical route filename and `.PKGINFO`-derived fields
//!   (depends/pkgdesc/relations) stay empty. Publishing still succeeds (201);
//!   only the desc metadata richness differs until a decoder lands.

use std::io::Write as IoWrite;
use std::sync::Arc;

use axum::body::Body;
use flate2::Compression;
use flate2::write::GzEncoder;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderValue, StatusCode};
use serde_json::Value;

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    DependencyScanInput, DependencyScanResult, ErrorEnvelope, ErrorResponseKind, ListVersionsOpts,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission, PermissionInput,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, artifact_rule, basic_auth_challenge, by_params,
    bytes_response_with_etag, publish_immutable_version_blob_response,
    registry_error_response_for_kind, registry_error_to_module_response, serve_registry_blob,
};

// ---- validation (arch-validation.ts) ----------------------------------------

/// Pacman/Arch package names: letters, digits and `@ . _ + -`; never starts
/// with a hyphen, dot, or plus... except `.`/`@` are allowed as first char per
/// the TS regex `[A-Za-z0-9@._]`.
pub fn is_valid_arch_pkg_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_') => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '+' | '-'))
}

/// `pkgver` is `[epoch:]version-pkgrel`; allow the chars pacman uses for those.
pub fn is_valid_arch_pkg_ver(version: &str) -> bool {
    let mut chars = version.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    version.len() <= 255
        && chars
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | ':' | '~' | '-'))
}

/// A pacman architecture token (`x86_64`, `aarch64`, `any`, ...).
pub fn is_valid_arch_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= 64
        && arch.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Repository (database) name — appears in `<repo>.db` and the mount tree.
pub fn is_valid_arch_repo(repo: &str) -> bool {
    let mut chars = repo.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    repo.len() <= 128 && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Whether a filename names a pacman package archive (`*.pkg.tar.zst|.xz`),
/// with no path separators.
pub fn is_arch_pkg_file(file: &str) -> bool {
    if file.contains('/') || file.contains('\\') {
        return false;
    }
    let Some(base) = file.strip_suffix(".pkg.tar.zst").or_else(|| file.strip_suffix(".pkg.tar.xz"))
    else {
        return false;
    };
    !base.is_empty()
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'-'))
}

/// Route-level filename schema: 1..=512 chars plus [`is_arch_pkg_file`].
fn is_valid_pkg_file_param(file: &str) -> bool {
    !file.is_empty() && file.len() <= 512 && is_arch_pkg_file(file)
}

// ---- vercmp (arch-vercmp.ts) --------------------------------------------------

const fn is_digit_byte(c: u8) -> bool {
    c.is_ascii_digit()
}

const fn is_alpha_byte(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_uppercase()
}

fn split_epoch(v: &str) -> (u64, &str) {
    let Some(colon) = v.find(':') else {
        return (0, v);
    };
    let head = &v[..colon];
    if !head.is_empty() && head.bytes().all(is_digit_byte) {
        // Saturate like a float comparison would for absurd epochs.
        let epoch = head.parse::<u64>().unwrap_or(u64::MAX);
        return (epoch, &v[colon + 1..]);
    }
    (0, v)
}

fn split_pkgrel(v: &str) -> (&str, Option<&str>) {
    match v.rfind('-') {
        Some(dash) => (&v[..dash], Some(&v[dash + 1..])),
        None => (v, None),
    }
}

/// Compare two raw version segments (no epoch, no pkgrel) like rpmvercmp.
fn raw_ver_cmp(a: &[u8], b: &[u8]) -> i32 {
    if a == b {
        return 0;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a.len() || j < b.len() {
        // Skip any run of non-alphanumeric separators on both sides. The runs
        // are themselves decisive: the side with the LONGER separator run is
        // newer ("2___a" > "2_a", "1.0~rc1" > "1.0rc1").
        let a_sep = i;
        let b_sep = j;
        while i < a.len() && !is_digit_byte(a[i]) && !is_alpha_byte(a[i]) {
            i += 1;
        }
        while j < b.len() && !is_digit_byte(b[j]) && !is_alpha_byte(b[j]) {
            j += 1;
        }
        if i - a_sep != j - b_sep {
            return if i - a_sep < j - b_sep { -1 } else { 1 };
        }
        // One side ran out of characters: settle below on the RAW positions.
        if i >= a.len() || j >= b.len() {
            break;
        }

        let a_digit = is_digit_byte(a[i]);
        let b_digit = is_digit_byte(b[j]);
        // A numeric block always outranks an alpha block.
        if a_digit != b_digit {
            return if a_digit { 1 } else { -1 };
        }

        if a_digit {
            let a_start = i;
            while i < a.len() && is_digit_byte(a[i]) {
                i += 1;
            }
            let b_start = j;
            while j < b.len() && is_digit_byte(b[j]) {
                j += 1;
            }
            let an = trim_leading_zeros(&a[a_start..i]);
            let bn = trim_leading_zeros(&b[b_start..j]);
            if an.len() != bn.len() {
                return if an.len() > bn.len() { 1 } else { -1 };
            }
            if an != bn {
                return if an > bn { 1 } else { -1 };
            }
        } else {
            let a_start = i;
            while i < a.len() && is_alpha_byte(a[i]) {
                i += 1;
            }
            let b_start = j;
            while j < b.len() && is_alpha_byte(b[j]) {
                j += 1;
            }
            let seg_a = &a[a_start..i];
            let seg_b = &b[b_start..j];
            if seg_a != seg_b {
                return if seg_a > seg_b { 1 } else { -1 };
            }
        }
    }
    // rpmvercmp's final showdown tests the RAW next character: a leftover that
    // starts with a letter loses to having run out ("1.5b" < "1.5"), while any
    // other leftover — digit or separator prefix — wins ("1.5.a" > "1.5"). Both
    // sides exhausted with equal separator runs also lands here (-1), the same
    // asymmetry libalpm ships.
    let a_left = i < a.len();
    let b_left = j < b.len();
    let a_loses = if a_left { is_alpha_byte(a[i]) } else { !(b_left && is_alpha_byte(b[j])) };
    if a_loses {
        return -1;
    }
    1
}

fn trim_leading_zeros(mut segment: &[u8]) -> &[u8] {
    while let Some((first, rest)) = segment.split_first()
        && *first == b'0'
    {
        segment = rest;
    }
    segment
}

/// `-1 / 0 / 1` for `a` < / == / > `b` under pacman version ordering:
/// epoch numerically, then the version blocks, then pkgrel — but pkgrel only
/// when BOTH versions carry one ("1.5" == "1.5-1", as libalpm ships).
pub fn arch_vercmp(a: &str, b: &str) -> i32 {
    if a == b {
        return 0;
    }
    let (epoch_a, rest_a) = split_epoch(a);
    let (epoch_b, rest_b) = split_epoch(b);
    if epoch_a != epoch_b {
        return if epoch_a > epoch_b { 1 } else { -1 };
    }
    let (ver_a, rel_a) = split_pkgrel(rest_a);
    let (ver_b, rel_b) = split_pkgrel(rest_b);
    let ver_cmp = raw_ver_cmp(ver_a.as_bytes(), ver_b.as_bytes());
    if ver_cmp != 0 {
        return ver_cmp;
    }
    match (rel_a, rel_b) {
        (Some(rel_a), Some(rel_b)) => raw_ver_cmp(rel_a.as_bytes(), rel_b.as_bytes()),
        _ => 0,
    }
}

// ---- .PKGINFO parsing (arch-validation.ts parsePkgInfo) -----------------------

/// Parsed `.PKGINFO` payload; relation keys accumulate, unknown keys are ignored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ArchPkgInfo {
    pub pkgname: Option<String>,
    pub pkgbase: Option<String>,
    pub pkgver: Option<String>,
    pub arch: Option<String>,
    pub pkgdesc: Option<String>,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
    pub conflicts: Vec<String>,
    pub replaces: Vec<String>,
    pub optdepends: Vec<String>,
}

/// Parse a `.PKGINFO` text body: one `key = value` per line, `#` comments;
/// `depend`/`provides`/`conflict`/`replaces`/`optdepend` may repeat. Empty
/// values skip the line entirely (as in TS).
pub fn parse_pkginfo_text(text: &str) -> ArchPkgInfo {
    let mut info = ArchPkgInfo::default();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "pkgname" => info.pkgname = Some(value.to_string()),
            "pkgbase" => info.pkgbase = Some(value.to_string()),
            "pkgver" => info.pkgver = Some(value.to_string()),
            "arch" => info.arch = Some(value.to_string()),
            "pkgdesc" => info.pkgdesc = Some(value.to_string()),
            "depend" => info.depends.push(value.to_string()),
            "provides" => info.provides.push(value.to_string()),
            "conflict" => info.conflicts.push(value.to_string()),
            "replaces" => info.replaces.push(value.to_string()),
            "optdepend" => info.optdepends.push(value.to_string()),
            _ => {}
        }
    }
    info
}

/// `{pkgname, pkgver, arch}` derived from a canonical pacman filename.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgFileNameParts {
    pub pkgname: String,
    pub pkgver: String,
    pub arch: String,
}

/// Split `<pkgname>-<version>-<pkgrel>-<arch>.pkg.tar.<ext>` from the right:
/// arch is the segment before `.pkg`, pkgrel and version the two segments
/// before that, everything else the name. `None` when the shape doesn't match.
pub fn parse_arch_pkg_filename(file: &str) -> Option<PkgFileNameParts> {
    let ext = if file.ends_with(".pkg.tar.zst") {
        ".pkg.tar.zst"
    } else if file.ends_with(".pkg.tar.xz") {
        ".pkg.tar.xz"
    } else {
        return None;
    };
    let base = &file[..file.len() - ext.len()];
    let arch_dash = base.rfind('-')?;
    if arch_dash == 0 {
        return None;
    }
    let arch = &base[arch_dash + 1..];
    let name_pkgrel = &base[..arch_dash];
    let pkgrel_dash = name_pkgrel.rfind('-')?;
    if pkgrel_dash == 0 {
        return None;
    }
    let pkgrel = &name_pkgrel[pkgrel_dash + 1..];
    let name_ver = &name_pkgrel[..pkgrel_dash];
    let ver_dash = name_ver.rfind('-')?;
    if ver_dash == 0 {
        return None;
    }
    let version = &name_ver[ver_dash + 1..];
    let pkgname = &name_ver[..ver_dash];
    let pkgver = format!("{version}-{pkgrel}");
    if !is_valid_arch_pkg_name(pkgname)
        || !is_valid_arch_pkg_ver(&pkgver)
        || !is_valid_arch_arch(arch)
    {
        return None;
    }
    Some(PkgFileNameParts { pkgname: pkgname.to_string(), pkgver, arch: arch.to_string() })
}

/// The canonical pacman package filename for a stored version.
pub fn arch_pkg_file_name(pkgname: &str, pkgver: &str, arch: &str) -> String {
    format!("{pkgname}-{pkgver}-{arch}.pkg.tar.zst")
}

// ---- persisted metadata (arch-validation.ts ArchVersionMetaSchema) -------------

/// What we persist per published package version (strict schema: unknown
/// fields reject, mirroring zod `strictObject`).
#[derive(Clone, Debug, PartialEq)]
pub struct ArchVersionMeta {
    /// CAS blob digest of the package payload (`sha256:<hex>`).
    pub blob_digest: String,
    /// sha256 hex of the whole package.
    pub sha256: String,
    /// Canonical package filename = blob scope leaf.
    pub filename: String,
    pub pkgname: String,
    pub pkgver: String,
    pub arch: String,
    /// On-disk (compressed) size of the package in bytes.
    pub csize: i64,
    /// Runtime dependencies (`depend = ...` lines from `.PKGINFO`).
    pub depends: Vec<String>,
    /// Split-package base, when it differs from `pkgname`.
    pub pkgbase: Option<String>,
    pub provides: Option<Vec<String>>,
    pub conflicts: Option<Vec<String>>,
    pub replaces: Option<Vec<String>>,
    pub optdepends: Option<Vec<String>>,
    pub pkgdesc: Option<String>,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_relation_list(values: &Option<Vec<String>>) -> bool {
    values
        .as_ref()
        .is_none_or(|xs| xs.len() <= 4096 && xs.iter().all(|x| !x.is_empty() && x.len() <= 512))
}

impl ArchVersionMeta {
    /// Validate against the strict persisted-metadata bounds (`false` on any
    /// violation, mirroring zod `safeParse` failure).
    fn validate(&self) -> bool {
        self.blob_digest.strip_prefix("sha256:").is_some_and(|hex| is_lower_hex(hex, 64))
            && is_lower_hex(&self.sha256, 64)
            && is_valid_pkg_file_param(&self.filename)
            && !self.pkgname.is_empty()
            && self.pkgname.len() <= 255
            && is_valid_arch_pkg_name(&self.pkgname)
            && !self.pkgver.is_empty()
            && self.pkgver.len() <= 255
            && is_valid_arch_pkg_ver(&self.pkgver)
            && is_valid_arch_arch(&self.arch)
            && self.csize >= 0
            && self.depends.len() <= 4096
            && self.depends.iter().all(|d| !d.is_empty() && d.len() <= 512)
            && self
                .pkgbase
                .as_ref()
                .is_none_or(|b| !b.is_empty() && b.len() <= 255 && is_valid_arch_pkg_name(b))
            && valid_relation_list(&self.provides)
            && valid_relation_list(&self.conflicts)
            && valid_relation_list(&self.replaces)
            && valid_relation_list(&self.optdepends)
            && self.pkgdesc.as_ref().is_none_or(|d| d.len() <= 8192)
    }
}

fn meta_to_json(meta: &ArchVersionMeta) -> Value {
    let mut obj = serde_json::json!({
        "blobDigest": meta.blob_digest,
        "sha256": meta.sha256,
        "filename": meta.filename,
        "pkgname": meta.pkgname,
        "pkgver": meta.pkgver,
        "arch": meta.arch,
        "csize": meta.csize,
        "depends": meta.depends,
    });
    if let Some(pkgbase) = &meta.pkgbase {
        obj["pkgbase"] = Value::from(pkgbase.clone());
    }
    for (key, values) in [
        ("provides", &meta.provides),
        ("conflicts", &meta.conflicts),
        ("replaces", &meta.replaces),
        ("optdepends", &meta.optdepends),
    ] {
        if let Some(values) = values {
            obj[key] = serde_json::to_value(values).unwrap_or(Value::Array(vec![]));
        }
    }
    if let Some(pkgdesc) = &meta.pkgdesc {
        obj["pkgdesc"] = Value::from(pkgdesc.clone());
    }
    obj
}

/// Parse stored metadata strictly (`None` on unknown fields or bound
/// violations), mirroring zod `strictObject` + `safeParse`.
pub fn parse_arch_version_meta(value: Option<&Value>) -> Option<ArchVersionMeta> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Raw {
        blob_digest: String,
        sha256: String,
        filename: String,
        pkgname: String,
        pkgver: String,
        arch: String,
        csize: i64,
        depends: Vec<String>,
        pkgbase: Option<String>,
        provides: Option<Vec<String>>,
        conflicts: Option<Vec<String>>,
        replaces: Option<Vec<String>>,
        optdepends: Option<Vec<String>>,
        pkgdesc: Option<String>,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    let meta = ArchVersionMeta {
        blob_digest: raw.blob_digest,
        sha256: raw.sha256,
        filename: raw.filename,
        pkgname: raw.pkgname,
        pkgver: raw.pkgver,
        arch: raw.arch,
        csize: raw.csize,
        depends: raw.depends,
        pkgbase: raw.pkgbase,
        provides: raw.provides,
        conflicts: raw.conflicts,
        replaces: raw.replaces,
        optdepends: raw.optdepends,
        pkgdesc: raw.pkgdesc,
    };
    meta.validate().then_some(meta)
}

// ---- sync database generation (arch-db.ts) --------------------------------------

/// Blob/asset kind for stored pacman package files.
pub const ARCH_PKG_KIND: &str = "arch_package";
const PKG_MEDIA_TYPE: &str = "application/octet-stream";
const GZIP_CONTENT_TYPE: &str = "application/gzip";

/// Stable blob-ref scope for a published pacman package (the bare filename).
pub fn arch_blob_scope(filename: &str) -> String {
    filename.to_string()
}

/// Render one `desc` file body: `%KEY%\nvalue(s)\n\n` sections in libalpm's
/// expected order; absent/empty sections are skipped entirely.
pub fn build_desc_file(entry: &ArchVersionMeta) -> String {
    let sections: Vec<(&str, SectionValue)> = vec![
        ("FILENAME", SectionValue::Text(entry.filename.clone())),
        ("NAME", SectionValue::Text(entry.pkgname.clone())),
        // %BASE% identifies the split-package base; emitted only when present
        // (and it differs from %NAME% for split packages).
        ("BASE", entry.pkgbase.clone().map_or(SectionValue::Absent, SectionValue::Text)),
        ("VERSION", SectionValue::Text(entry.pkgver.clone())),
        ("DESC", entry.pkgdesc.clone().map_or(SectionValue::Absent, SectionValue::Text)),
        ("CSIZE", SectionValue::Number(entry.csize)),
        ("ARCH", SectionValue::Text(entry.arch.clone())),
        ("SHA256SUM", SectionValue::Text(entry.sha256.clone())),
        ("REPLACES", entry.replaces.clone().map_or(SectionValue::Absent, SectionValue::List)),
        ("CONFLICTS", entry.conflicts.clone().map_or(SectionValue::Absent, SectionValue::List)),
        ("PROVIDES", entry.provides.clone().map_or(SectionValue::Absent, SectionValue::List)),
        ("DEPENDS", SectionValue::List(entry.depends.clone())),
        ("OPTDEPENDS", entry.optdepends.clone().map_or(SectionValue::Absent, SectionValue::List)),
    ];
    let mut out = String::new();
    for (key, value) in sections {
        let lines: Vec<String> = match value {
            SectionValue::Absent => continue,
            SectionValue::Text(text) => {
                if text.is_empty() {
                    continue;
                }
                vec![text]
            }
            SectionValue::Number(number) => vec![number.to_string()],
            SectionValue::List(items) => {
                if items.is_empty() {
                    continue;
                }
                items
            }
        };
        out.push_str(&format!("%{key}%\n{}\n\n", lines.join("\n")));
    }
    out
}

enum SectionValue {
    Absent,
    Text(String),
    Number(i64),
    List(Vec<String>),
}

/// Split a path into ustar `name` (≤100 bytes) and `prefix` (≤155 bytes) parts
/// at the latest `/` boundary that keeps both within their limits. `None` when
/// no such split exists (the caller then emits a pax extended header).
fn ustar_path_parts(name: &str) -> Option<(String, String)> {
    let bytes = name.as_bytes();
    if bytes.len() <= 100 {
        return Some((name.to_string(), String::new()));
    }
    for i in (1..bytes.len()).rev() {
        if bytes[i] != b'/' {
            continue;
        }
        let tail = &name[i + 1..];
        let head = &name[..i];
        if !tail.is_empty() && tail.len() <= 100 && head.len() <= 155 {
            return Some((tail.to_string(), head.to_string()));
        }
    }
    None
}

/// A POSIX pax extended-header record (`<len> key=value\n`); the length prefix
/// counts its own digits, so iterate until the encoding is self-consistent.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let mut len = key.len() + value.len() + 4;
    loop {
        let record = format!("{len} {key}={value}\n");
        if record.len() == len {
            return record.into_bytes();
        }
        len = record.len();
    }
}

/// A 512-byte ustar header (`name` fits name+prefix; typeflag `0` file / `x`
/// pax). Fixed mtime 0 keeps the archive deterministic.
fn tar_header(name: &str, size: usize, type_flag: u8) -> Option<[u8; 512]> {
    let (entry_name, prefix) = ustar_path_parts(name)?;
    let mut header = [0u8; 512];
    let name_bytes = entry_name.as_bytes();
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[100..108].copy_from_slice(b"0000644\0"); // mode
    header[108..116].copy_from_slice(b"0000000\0"); // uid
    header[116..124].copy_from_slice(b"0000000\0"); // gid
    let size_field = format!("{:011o}\0", size);
    header[124..136].copy_from_slice(size_field.as_bytes()); // size
    header[136..148].copy_from_slice(b"00000000000\0"); // mtime — fixed at 0
    header[156] = type_flag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let prefix_bytes = prefix.as_bytes();
    header[345..345 + prefix_bytes.len()].copy_from_slice(prefix_bytes);
    // Checksum field computed over the header with the checksum bytes as spaces.
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|b| *b as u32).sum();
    let checksum = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(checksum.as_bytes());
    Some(header)
}

fn pad_to_512(size: usize) -> usize {
    (512 - (size % 512)) % 512
}

/// Concatenate ustar `<pkgname>-<pkgver>/desc` file entries into a tar stream,
/// sorted deterministically (pkgname, pkgver, arch, filename). Over-long paths
/// ride a POSIX pax extended header ahead of a truncated-but-valid member.
pub fn build_db_tar(entries: &[ArchVersionMeta]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.pkgname
            .cmp(&b.pkgname)
            .then_with(|| a.pkgver.cmp(&b.pkgver))
            .then_with(|| a.arch.cmp(&b.arch))
            .then_with(|| a.filename.cmp(&b.filename))
    });

    let mut chunks: Vec<Vec<u8>> = Vec::new();
    for entry in &sorted {
        // No explicit directory entry: extractors create the parent dir from
        // the file path, and a bare `<pkgname>-<pkgver>/` has no `/` to split
        // on for the ustar prefix field anyway.
        let path = format!("{}-{}/desc", entry.pkgname, entry.pkgver);
        let desc = build_desc_file(entry).into_bytes();
        let lead_end = path.find('/').unwrap_or(path.len());
        let lead = &path[..lead_end];
        if ustar_path_parts(&path).is_none() {
            // `<pkgname>-<pkgver>` exceeds ustar's 155-byte prefix field and
            // contains no `/` to split at. Emit a pax extended header carrying
            // the real path — libarchive, which pacman reads sync DBs with,
            // applies it transparently — followed by the member under a
            // truncated-but-valid ustar name for readers without pax support.
            let record = pax_record("path", &path);
            let pax_name = format!("PaxHeaders/{}", &lead[..lead.len().min(89)]);
            if let Some(header) = tar_header(&pax_name, record.len(), b'x') {
                chunks.push(header.to_vec());
                chunks.push(record.clone());
                let pad = pad_to_512(record.len());
                if pad > 0 {
                    chunks.push(vec![0u8; pad]);
                }
            }
        }
        // With a pax header emitted above, the ustar member carries a truncated
        // leading component; pax-aware readers substitute the real path.
        let ustar_name = match ustar_path_parts(&path) {
            Some(_) => path.clone(),
            None => format!("{}/desc", &lead[..lead.len().min(155)]),
        };
        if let Some(header) = tar_header(&ustar_name, desc.len(), b'0') {
            chunks.push(header.to_vec());
            chunks.push(desc.clone());
            let pad = pad_to_512(desc.len());
            if pad > 0 {
                chunks.push(vec![0u8; pad]);
            }
        }
    }
    // Two zero blocks terminate the archive.
    chunks.push(vec![0u8; 1024]);

    let total: usize = chunks.iter().map(Vec::len).sum();
    let mut tar = Vec::with_capacity(total);
    for chunk in chunks {
        tar.extend_from_slice(&chunk);
    }
    tar
}

/// The sync DB: exact gzip bytes plus the uncompressed tar they inflate to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchDb {
    /// gzip(tar) — served at `<repo>.db` / `<repo>.db.tar.gz`.
    pub gz: Vec<u8>,
    /// The uncompressed tar bytes.
    pub tar: Vec<u8>,
}

/// Build the sync DB (gzip'd tar) for a repo's live package versions. gzip is
/// emitted with mtime 0, so identical tar bytes gzip to identical output and
/// the ETag stays deterministic.
pub fn build_arch_db(entries: &[ArchVersionMeta]) -> ArchDb {
    let tar = build_db_tar(entries);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar).ok();
    let gz = encoder.finish().unwrap_or_default();
    ArchDb { gz, tar }
}

// ---- package archive reading (pkg-parse.ts) -------------------------------------

/// Locate a named file in an uncompressed tar stream (or `None`).
fn read_tar_member<'a>(tar: &'a [u8], wanted: &[&str]) -> Option<&'a [u8]> {
    let mut offset = 0usize;
    let mut scanned = 0usize;
    while offset + 512 <= tar.len() && scanned < 512 {
        let header = &tar[offset..offset + 512];
        // An all-zero block marks the end of the archive.
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name_end = header.iter().take(100).position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end]).ok()?;
        if name.is_empty() {
            break;
        }
        let mut size_str = String::new();
        for code in header.iter().take(136).skip(124).copied() {
            if code == 0 || code == 0x20 {
                continue;
            }
            size_str.push(code as char);
        }
        let size: usize = if size_str.is_empty() {
            0
        } else {
            usize::from_str_radix(size_str.trim_end_matches('\0'), 8).unwrap_or(usize::MAX)
        };
        let data_start = offset + 512;
        if size == usize::MAX || data_start + size > tar.len() {
            break;
        }
        if wanted.contains(&name) {
            return Some(&tar[data_start..data_start + size]);
        }
        offset = data_start + size.div_ceil(512) * 512;
        scanned += 1;
    }
    None
}

/// Why a package archive's `.PKGINFO` could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgInfoFailure {
    /// Not a readable archive at all.
    Malformed,
    /// A compression layer this build cannot inflate (xz; see also the module
    /// deviation note for zstd). Callers fall back to filename identity.
    UnsupportedCompression,
}

/// Extract and parse `.PKGINFO` from a pacman package archive. xz packages
/// report [`PkgInfoFailure::UnsupportedCompression`] so the publisher falls
/// back to the canonical filename identity.
pub fn read_pkg_info(bytes: &[u8]) -> Result<ArchPkgInfo, PkgInfoFailure> {
    const XZ_MAGIC: [u8; 6] = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];
    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
    if bytes.is_empty() {
        return Err(PkgInfoFailure::Malformed);
    }
    // No zstd/xz decoder in the frozen dependency set: compressed frames
    // report unsupported_compression so the publisher falls back to filename
    // identity. Anything else is walked as a bare tar (which also keeps the
    // parser unit-testable without a compressor); a missing .PKGINFO reports
    // malformed, exactly like TS's failed-inflation path.
    if bytes.starts_with(&XZ_MAGIC) || bytes.starts_with(&ZSTD_MAGIC) {
        return Err(PkgInfoFailure::UnsupportedCompression);
    }
    let Some(pkginfo) = read_tar_member(bytes, &[".PKGINFO", "./.PKGINFO"]) else {
        return Err(PkgInfoFailure::Malformed);
    };
    Ok(parse_pkginfo_text(&String::from_utf8_lossy(pkginfo)))
}

// ---- publish request planning (arch-publish.ts) ----------------------------------

/// A validated publish plan.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchPublishPlan {
    pub pkgname: String,
    /// Stored package-version key (`<pkgver>` — already includes pkgrel).
    pub version: String,
    /// Canonical package filename = blob scope leaf.
    pub filename: String,
    pub digest: String,
    pub metadata: ArchVersionMeta,
}

/// A rejected publish: protocol message + status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// Parse a publish request into a plan. Identity comes from the package's
/// `.PKGINFO`; any field the archive cannot supply (e.g. xz/zstd compression we
/// cannot inflate) falls back to the canonical route filename.
pub fn parse_arch_publish_request(
    file_param: &str,
    bytes: &[u8],
) -> Result<ArchPublishPlan, ArchPublishError> {
    if !is_valid_pkg_file_param(file_param) {
        return Err(ArchPublishError {
            error: "invalid package filename".into(),
            status: StatusCode::BAD_REQUEST,
        });
    }
    let filename = file_param.to_string();
    if bytes.is_empty() {
        return Err(ArchPublishError {
            error: "empty package".into(),
            status: StatusCode::BAD_REQUEST,
        });
    }

    let from_name = parse_arch_pkg_filename(&filename);
    let parsed = read_pkg_info(bytes);
    if parsed == Err(PkgInfoFailure::Malformed) {
        return Err(ArchPublishError {
            error: "malformed package archive".into(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        });
    }
    let info = parsed.ok();

    // When the archive's `.PKGINFO` and the route filename both name an
    // identity field, they must agree — otherwise we'd persist metadata that
    // contradicts the stored filename.
    if let (Some(info), Some(from_name)) = (&info, &from_name) {
        let mismatch = (info.pkgname.is_some()
            && info.pkgname.as_deref() != Some(from_name.pkgname.as_str()))
            || (info.pkgver.is_some() && info.pkgver.as_deref() != Some(from_name.pkgver.as_str()))
            || (info.arch.is_some() && info.arch.as_deref() != Some(from_name.arch.as_str()));
        if mismatch {
            return Err(ArchPublishError {
                error: "package metadata does not match filename".into(),
                status: StatusCode::UNPROCESSABLE_ENTITY,
            });
        }
    }

    let pick = |info_field: Option<&String>, name_field: Option<&String>| {
        info_field.or(name_field).cloned()
    };
    let pkgname = pick(
        info.as_ref().and_then(|i| i.pkgname.as_ref()),
        from_name.as_ref().map(|f| &f.pkgname),
    );
    let pkgver =
        pick(info.as_ref().and_then(|i| i.pkgver.as_ref()), from_name.as_ref().map(|f| &f.pkgver));
    let arch =
        pick(info.as_ref().and_then(|i| i.arch.as_ref()), from_name.as_ref().map(|f| &f.arch));
    let (Some(pkgname), Some(pkgver), Some(arch)) = (pkgname, pkgver, arch) else {
        return Err(ArchPublishError {
            error: "could not determine pkgname/pkgver/arch".into(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        });
    };
    if !is_valid_arch_pkg_name(&pkgname)
        || !is_valid_arch_pkg_ver(&pkgver)
        || !is_valid_arch_arch(&arch)
    {
        return Err(ArchPublishError {
            error: "invalid pkgname/pkgver/arch".into(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        });
    }

    let digest_value = hooti_core::compute_digest(bytes);
    let digest = digest_value.as_str().to_string();
    let sha256 = digest_value.hex().to_string();
    let non_empty = |xs: &Vec<String>| (!xs.is_empty()).then(|| xs.clone());

    let candidate = ArchVersionMeta {
        blob_digest: digest.clone(),
        sha256,
        filename: filename.clone(),
        pkgname: pkgname.clone(),
        pkgver: pkgver.clone(),
        arch: arch.clone(),
        csize: bytes.len() as i64,
        depends: info.as_ref().map_or_else(Vec::new, |i| i.depends.clone()),
        // Only persist relation lists / pkgbase when present (and distinct)
        // so optional fields stay absent, not empty, for dependency-free
        // single packages.
        pkgbase: info.as_ref().and_then(|i| i.pkgbase.clone()).filter(|base| *base != pkgname),
        provides: info.as_ref().and_then(|i| non_empty(&i.provides)),
        conflicts: info.as_ref().and_then(|i| non_empty(&i.conflicts)),
        replaces: info.as_ref().and_then(|i| non_empty(&i.replaces)),
        optdepends: info.as_ref().and_then(|i| non_empty(&i.optdepends)),
        pkgdesc: info.as_ref().and_then(|i| i.pkgdesc.clone()).filter(|d| !d.is_empty()),
    };
    if !candidate.validate() {
        return Err(ArchPublishError {
            error: "invalid package metadata".into(),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        });
    }

    Ok(ArchPublishPlan { pkgname, version: pkgver, filename, digest, metadata: candidate })
}

// ---- AUR-style RPC (aur-rpc.ts) ----------------------------------------------------

/// The real AUR caps `arg[]` (~250); mirror that bound so a single anonymous
/// request cannot fan out into thousands of serial DB lookups.
pub const AUR_MAX_ARGS: usize = 200;

/// One result of the AUR RPC response shape.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AurResult {
    #[serde(rename = "ID")]
    pub id: usize,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "PackageBaseID")]
    pub package_base_id: usize,
    #[serde(rename = "PackageBase")]
    pub package_base: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "Depends", skip_serializing_if = "Option::is_none")]
    pub depends: Option<Vec<String>>,
    #[serde(rename = "URL")]
    pub url: Option<String>,
    #[serde(rename = "NumVotes")]
    pub num_votes: i64,
    #[serde(rename = "Popularity")]
    pub popularity: f64,
    #[serde(rename = "OutOfDate")]
    pub out_of_date: Option<()>,
    #[serde(rename = "Maintainer")]
    pub maintainer: Option<String>,
    #[serde(rename = "FirstSubmitted")]
    pub first_submitted: i64,
    #[serde(rename = "LastModified")]
    pub last_modified: i64,
}

/// The AUR RPC response envelope.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AurResponse {
    pub version: u8,
    #[serde(rename = "type")]
    pub response_type: String,
    pub resultcount: usize,
    pub results: Vec<AurResult>,
}

fn aur_to_result(index: usize, meta: &ArchVersionMeta) -> AurResult {
    AurResult {
        id: index,
        name: meta.pkgname.clone(),
        package_base_id: index,
        // For split packages pkgbase differs from pkgname; helpers (yay/paru)
        // use PackageBase to locate the PKGBUILD. Falls back to the name.
        package_base: meta.pkgbase.clone().unwrap_or_else(|| meta.pkgname.clone()),
        version: meta.pkgver.clone(),
        description: meta.pkgdesc.clone(),
        depends: (!meta.depends.is_empty()).then(|| meta.depends.clone()),
        url: None,
        num_votes: 0,
        popularity: 0.0,
        out_of_date: None,
        maintainer: None,
        first_submitted: 0,
        last_modified: 0,
    }
}

/// Build an RPC response from resolved package metadata, in order.
pub fn build_aur_response(response_type: &str, metas: &[ArchVersionMeta]) -> AurResponse {
    AurResponse {
        version: 5,
        response_type: response_type.to_string(),
        resultcount: metas.len(),
        results: metas
            .iter()
            .enumerate()
            .map(|(index, meta)| aur_to_result(index + 1, meta))
            .collect(),
    }
}

/// Percent-decode a query token the way `URLSearchParams` does: `+` is a
/// space, `%XX` decodes after that substitution.
fn decode_query_token(token: &str) -> String {
    percent_encoding::percent_decode_str(&token.replace('+', "%20"))
        .decode_utf8_lossy()
        .into_owned()
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_query_token(key), decode_query_token(value))
        })
        .collect()
}

/// Read requested package names from parsed RPC query pairs (`arg[]` repeated,
/// or `arg`), de-duplicated preserving first-seen order and capped at
/// [`AUR_MAX_ARGS`].
pub fn aur_requested_names(pairs: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<&str> =
        pairs.iter().filter(|(key, _)| key == "arg[]").map(|(_, value)| value.as_str()).collect();
    if let Some((_, single)) = pairs.iter().find(|(key, _)| key == "arg") {
        names.push(single.as_str());
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for name in names {
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        out.push(name.to_string());
        if out.len() >= AUR_MAX_ARGS {
            break;
        }
    }
    out
}

/// The single search term for `type=search` (`arg[]` first, else `arg`),
/// trimmed; `None` when empty.
pub fn aur_search_term(pairs: &[(String, String)]) -> Option<String> {
    let term = pairs
        .iter()
        .find(|(key, _)| key == "arg[]")
        .or_else(|| pairs.iter().find(|(key, _)| key == "arg"))
        .map(|(_, value)| value.trim())
        .unwrap_or("");
    (!term.is_empty()).then(|| term.to_string())
}

/// Whether a hosted package matches an AUR `type=search` query: `by=name`
/// (the default) matches the package name; `by=name-desc` also matches the
/// description. Case-insensitive substring, as AUR's search is.
pub fn matches_aur_search(meta: &ArchVersionMeta, term: &str, by: &str) -> bool {
    let needle = term.to_lowercase();
    if meta.pkgname.to_lowercase().contains(&needle) {
        return true;
    }
    if by == "name-desc"
        && let Some(pkgdesc) = &meta.pkgdesc
    {
        return pkgdesc.to_lowercase().contains(&needle);
    }
    false
}

/// Dependency-graph derivation: strip version constraints from `depends`
/// (`bar>=1.0` → `bar`), deduplicated preserving order.
fn arch_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let Some(depends) = metadata.get("depends").and_then(Value::as_array) else {
        return out;
    };
    for dep in depends {
        let Some(dep) = dep.as_str() else {
            continue;
        };
        // A `depend` may carry a version constraint (`bar>=1.0`); split the
        // bare name off at the first constraint operator.
        let cut = dep.find(['<', '>', '=']).unwrap_or(dep.len());
        let name = dep[..cut].trim();
        if !name.is_empty() && !out.iter().any(|(existing, _)| existing == name) {
            out.push((name.to_string(), String::new()));
        }
    }
    out
}

// ---- plugin -----------------------------------------------------------------------

/// The Arch Linux / pacman registry adapter.
#[derive(Debug)]
pub struct ArchAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "arch",
    display_name: "Arch",
    mount_segment: "arch",
    aliases: &["pacman"],
    // Only virtualizable is honest: generic virtual fan-out works without
    // adapter-specific machinery, while proxy creation requires proxyIngest.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[],
};

/// Whether a `:file` segment names the sync DB (`<repo>.db` /
/// `<repo>.db.tar.gz`). The `<repo>.files` database is deliberately NOT served:
/// it is a DISTINCT pacman artifact carrying a `%FILES%` manifest we do not
/// capture, so aliasing it to the desc-only `.db` would make `pacman -F`
/// ingest wrong data; such requests 404 honestly instead.
fn db_file_names(repo: &str) -> [String; 2] {
    [format!("{repo}.db"), format!("{repo}.db.tar.gz")]
}

fn json_status(body: &Value, status: StatusCode) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn error_json(status: StatusCode, message: impl Into<String>) -> RegistryResponse {
    let message = message.into();
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(status, &message),
    )
}

impl ArchAdapter {
    async fn require_package(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<PackageRow, RegistryError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
            .await?
            .ok_or_else(|| Errors::not_found(None))
    }

    /// Collect sync-DB entries. With `arch`, entries filter to the requested
    /// architecture (including `any`) keyed by `(pkgname, folded-arch)` so an
    /// `any` package replaces its arch-specific twin when newer. Without
    /// `arch`: one latest entry per package name across all architectures
    /// (used by the AUR search RPC). Selection uses `arch_vercmp`, so the DB
    /// exposes the CANONICAL highest version even when versions were published
    /// out of order (ties keep the earliest-created row).
    async fn collect_entries(
        &self,
        ctx: &RequestCtx,
        arch: Option<&str>,
    ) -> Result<Vec<ArchVersionMeta>, RegistryError> {
        let pkgs = ctx.data.list_packages(&ctx.repo.id).await?;
        if pkgs.is_empty() {
            return Ok(Vec::new());
        }
        let live_by_package = ctx.data.list_live_versions_for_packages(&pkgs, false).await?; // asc
        let mut latest_keys: Vec<String> = Vec::new();
        let mut latest: Vec<ArchVersionMeta> = Vec::new();
        for pkg in &pkgs {
            let Some(rows) = live_by_package.get(&pkg.id) else {
                continue;
            };
            for row in rows {
                let Some(meta) = parse_arch_version_meta(Some(&row.metadata)) else {
                    continue;
                };
                if let Some(arch) = arch
                    && meta.arch != arch
                    && meta.arch != "any"
                {
                    continue;
                }
                let key = match arch {
                    Some(arch) => format!(
                        "{}:{}",
                        meta.pkgname,
                        if meta.arch == "any" { arch } else { meta.arch.as_str() }
                    ),
                    None => meta.pkgname.clone(),
                };
                match latest_keys.iter().position(|existing| *existing == key) {
                    Some(index) => {
                        if arch_vercmp(&meta.pkgver, &latest[index].pkgver) > 0 {
                            latest[index] = meta;
                        }
                    }
                    None => {
                        latest_keys.push(key);
                        latest.push(meta);
                    }
                }
            }
        }
        Ok(latest)
    }

    /// Serve the regenerated sync DB (gzip'd tar) with a content-stable ETag.
    async fn serve_db(
        &self,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
        arch: &str,
    ) -> Result<RegistryResponse, RegistryError> {
        let db = build_arch_db(&self.collect_entries(ctx, Some(arch)).await?);
        Ok(bytes_response_with_etag(
            req_headers,
            &db.gz,
            &[("content-type", GZIP_CONTENT_TYPE)],
            None,
        ))
    }

    /// Serve a package blob, resolved from the stored asset by filename scope.
    async fn download(
        &self,
        ctx: &RequestCtx,
        file: &str,
    ) -> Result<RegistryResponse, RegistryError> {
        let scope = arch_blob_scope(file);
        let asset = ctx
            .data
            .find_asset_by_scope(ARCH_PKG_KIND, &scope)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: ARCH_PKG_KIND.into(),
                scope,
                content_type: PKG_MEDIA_TYPE.into(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// Latest live version's stored metadata for a package, selected by
    /// `arch_vercmp` over ALL live rows — the same canonical version the sync
    /// DB exposes, so `/rpc?type=info` agrees with what `pacman -Sy` installs
    /// even when versions were published out of order.
    async fn latest_meta(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageHandle,
    ) -> Result<Option<ArchVersionMeta>, RegistryError> {
        let rows = ctx
            .data
            .list_live_versions(pkg, ListVersionsOpts { order_created_desc: false, limit: None })
            .await?;
        let mut best: Option<ArchVersionMeta> = None;
        for row in &rows {
            let Some(meta) = parse_arch_version_meta(Some(&row.metadata)) else {
                continue;
            };
            let newer = match &best {
                Some(current) => arch_vercmp(&meta.pkgver, &current.pkgver) > 0,
                None => true,
            };
            if newer {
                best = Some(meta);
            }
        }
        Ok(best)
    }

    /// AUR-style RPC: `type=info`/`multiinfo` resolve exact names;
    /// `type=search` discovers packages by substring (the query yay/paru
    /// issues before resolving versions). Takes the request's decoded query.
    async fn rpc_with_query(
        &self,
        query: Option<&str>,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pairs = query.map(parse_query_pairs).unwrap_or_default();
        let response_type = pairs
            .iter()
            .find(|(key, _)| key == "type")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| "info".to_string());

        if response_type == "search" {
            let metas = self.rpc_search(&pairs, ctx).await?;
            let body =
                serde_json::to_value(build_aur_response("search", &metas)).unwrap_or(Value::Null);
            return Ok(json_status(&body, StatusCode::OK));
        }
        if response_type != "info" && response_type != "multiinfo" {
            let body = serde_json::json!({
                "version": 5,
                "type": "error",
                "resultcount": 0,
                "results": [],
                "error": "Incorrect request type specified.",
            });
            return Ok(json_status(&body, StatusCode::OK));
        }
        let mut metas = Vec::new();
        for name in aur_requested_names(&pairs) {
            // Guard the lookup key against a malformed package name before
            // hitting data.
            if !is_valid_arch_pkg_name(&name) {
                continue;
            }
            let Some(pkg) = self.require_package(ctx, &name).await.ok() else {
                continue;
            };
            if let Some(meta) = self.latest_meta(ctx, &PackageHandle::from(&pkg)).await? {
                metas.push(meta);
            }
        }
        let body =
            serde_json::to_value(build_aur_response(&response_type, &metas)).unwrap_or(Value::Null);
        Ok(json_status(&body, StatusCode::OK))
    }

    /// `type=search` over hosted packages' canonical (latest) metadata. An
    /// empty term yields no results rather than the whole repo, short-circuiting
    /// before touching the data layer.
    async fn rpc_search(
        &self,
        pairs: &[(String, String)],
        ctx: &RequestCtx,
    ) -> Result<Vec<ArchVersionMeta>, RegistryError> {
        let Some(term) = aur_search_term(pairs) else {
            return Ok(Vec::new());
        };
        let by = pairs
            .iter()
            .find(|(key, _)| key == "by")
            .map(|(_, value)| value.as_str())
            .unwrap_or("name-desc");
        let entries = self.collect_entries(ctx, None).await?;
        Ok(entries.into_iter().filter(|meta| matches_aur_search(meta, &term, by)).collect())
    }

    /// `PUT /<repo>/os/<arch>/<file>` — publish a pacman package.
    async fn publish(
        &self,
        file: &str,
        body: Body,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        // Route params validate repo/arch but NOT :file (matching TS, where the
        // publish handler validates the filename schema itself and throws
        // NAME_INVALID rendered in this module's envelope).
        if !is_valid_pkg_file_param(file) {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid package filename",
            ));
        }
        let Ok(bytes) = axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await
        else {
            // Bounded read crossed maxUploadBytes (TS reads unbounded).
            return Ok(error_json(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"));
        };

        let plan = match parse_arch_publish_request(file, &bytes) {
            Ok(plan) => plan,
            Err(failure) => return Ok(error_json(failure.status, failure.error)),
        };

        let scope = arch_blob_scope(&plan.filename);
        let data_handle = ctx.data.clone();
        let version = plan.version.clone();
        let metadata_json = meta_to_json(&plan.metadata);
        let asset_pkgname = plan.pkgname.clone();
        let asset_version = plan.version.clone();
        let asset_arch = plan.metadata.arch.clone();
        let asset_filename = plan.filename.clone();
        let scope_for_asset = scope.clone();
        let scan_name = plan.pkgname.clone();
        let size_bytes = bytes.len() as i64;

        publish_immutable_version_blob_response(
            ctx,
            PublishImmutableVersionBlobInput {
                package: NewPackageRef { name: plan.pkgname.clone(), namespace: None },
                version: version.clone(),
                blob: StoreBlobWithRefInput {
                    data: bytes,
                    media_type: Some(PKG_MEDIA_TYPE.into()),
                    kind: ARCH_PKG_KIND.into(),
                    scope: scope.clone(),
                    asset: None,
                },
                kind: ARCH_PKG_KIND.into(),
                scope,
                metadata_fn: Arc::new(move |_: &registry::StoredBlob| metadata_json.clone()),
                size_bytes,
                scan: ScanTag {
                    name: Some(scan_name),
                    version: Some(version.clone()),
                    media_type: Some(PKG_MEDIA_TYPE.into()),
                },
                asset_fn: Some(Arc::new(move |_: &registry::StoredBlob| {
                    Some(AssetWriteInput {
                        role: ARCH_PKG_KIND.into(),
                        package: None,
                        scope: Some(scope_for_asset.clone()),
                        path: Some(asset_filename.clone()),
                        media_type: Some(PKG_MEDIA_TYPE.into()),
                        size_bytes: None,
                        metadata: Some(serde_json::json!({
                            "pkgname": asset_pkgname,
                            "pkgver": asset_version,
                            "arch": asset_arch,
                        })),
                    })
                })),
                // Pacman packages are immutable: re-publishing an existing
                // version conflicts.
                version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                    let data = data_handle.clone();
                    let version = version.clone();
                    let handle = PackageHandle::from(pkg);
                    Box::pin(async move {
                        data.find_live_version(&handle, &version)
                            .await
                            .map(|row| row.is_some())
                            .unwrap_or(false)
                    })
                })),
            },
            Some(Arc::new({
                let pkgname = plan.pkgname.clone();
                let pkgver = plan.version.clone();
                let filename = plan.filename.clone();
                move |_success: &registry::PublishSuccess| {
                    let body = serde_json::json!({
                        "ok": true,
                        "pkgname": pkgname,
                        "pkgver": pkgver,
                        "filename": filename,
                    });
                    Box::pin(async move { json_status(&body, StatusCode::CREATED) })
                        as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
                }
            })),
            Some(Arc::new(|_pkg: &PackageRow| {
                Box::pin(async {
                    error_json(StatusCode::CONFLICT, "package version already exists")
                })
                    as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
            })),
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for ArchAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // `/rpc/` is a literal prefix declared before the `/:repo/...`
        // catch-alls (the route matcher tries routes in declared order).
        vec![
            RouteEntry::new(http::Method::GET, "/rpc/", "rpc"),
            RouteEntry::new(http::Method::GET, "/rpc", "rpc"),
            RouteEntry::new(http::Method::GET, "/:repo/os/:arch/:file", "fetch"),
            RouteEntry::new(http::Method::PUT, "/:repo/os/:arch/:file", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        if let Some(repo) = m.param("repo")
            && !is_valid_arch_repo(repo)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid repository",
            ));
        }
        if let Some(arch) = m.param("arch")
            && !is_valid_arch_arch(arch)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid arch",
            ));
        }
        // Package files scope to their artifact ref; DB requests normalize to
        // None and stay plain read/write.
        let resolver = by_params(vec![artifact_rule(ArtifactRuleOptions {
            param: "file",
            base: ArtifactParamOptions {
                normalize: Some(Arc::new(|file: &str, input: &PermissionInput| {
                    input
                        .param("repo")
                        .filter(|repo| is_valid_arch_repo(repo))
                        .filter(|_| is_arch_pkg_file(file))
                        .map(|_| file.to_string())
                })),
                ..ArtifactParamOptions::default()
            },
        })]);
        Ok(resolver.resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "rpc" => self.rpc_with_query(req.uri().query(), &ctx).await,
            "fetch" => {
                let repo = m.param("repo").unwrap_or_default().to_string();
                let arch = m.param("arch").unwrap_or_default().to_string();
                let file = m.param("file").unwrap_or_default().to_string();
                if db_file_names(&repo).contains(&file) {
                    self.serve_db(req.headers(), &ctx, &arch).await
                } else if is_arch_pkg_file(&file) {
                    self.download(&ctx, &file).await
                } else {
                    Err(Errors::not_found(None))
                }
            }
            "publish" => {
                let file = m.param("file").unwrap_or_default().to_string();
                let (_, body) = req.into_parts();
                self.publish(&file, body, &ctx).await
            }
            other => {
                tracing::warn!(handler = other, "arch: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: None,
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| DependencyScanResult {
                deps: arch_dependency_graph(&input.metadata),
                osv_ecosystem: None,
                purl_type: Some("alpm"),
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("blobDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

// ---- tests -------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn entry() -> ArchVersionMeta {
        ArchVersionMeta {
            blob_digest: format!("sha256:{}", "a".repeat(64)),
            sha256: "a".repeat(64),
            filename: "foo-1.2.3-1-x86_64.pkg.tar.zst".into(),
            pkgname: "foo".into(),
            pkgver: "1.2.3-1".into(),
            arch: "x86_64".into(),
            csize: 4096,
            depends: vec!["bar".into(), "baz>=1.0".into()],
            pkgbase: None,
            provides: None,
            conflicts: None,
            replaces: None,
            optdepends: None,
            pkgdesc: Some("demo package".into()),
        }
    }

    // ---- vercmp: FULL table from arch-vercmp.test.ts ----------------------------

    #[test]
    fn vercmp_equal_versions_compare_zero() {
        assert_eq!(arch_vercmp("1.2.3-1", "1.2.3-1"), 0);
    }

    #[test]
    fn vercmp_numeric_blocks_compare_as_integers_not_lexically() {
        // The whole point of vercmp: 1.10 > 1.2 even though "10" < "2" as strings.
        assert_eq!(arch_vercmp("1.10.0-1", "1.2.3-1"), 1);
        assert_eq!(arch_vercmp("1.2.3-1", "1.10.0-1"), -1);
    }

    #[test]
    fn vercmp_higher_pkgrel_wins_on_equal_version() {
        assert_eq!(arch_vercmp("1.2.3-2", "1.2.3-1"), 1);
    }

    #[test]
    fn vercmp_missing_pkgrel_equals_rel_suffixed_twin() {
        assert_eq!(arch_vercmp("1.2.3-1", "1.2.3"), 0);
        assert_eq!(arch_vercmp("1.2.3", "1.2.3-1"), 0);
    }

    #[test]
    fn vercmp_epoch_dominates_the_version() {
        // 1:1.0 > 9.9 because the epoch bumps it ahead regardless of version.
        assert_eq!(arch_vercmp("1:1.0-1", "9.9-1"), 1);
        assert_eq!(arch_vercmp("2:1.0-1", "1:9.9-1"), 1);
    }

    #[test]
    fn vercmp_numeric_blocks_outrank_alpha_blocks() {
        assert_eq!(arch_vercmp("1.0-1", "1.0a-1"), 1);
    }

    #[test]
    fn vercmp_longer_alpha_tail_loses_to_having_run_out() {
        assert_eq!(arch_vercmp("1.0-1", "1.0a-1"), 1);
        assert_eq!(arch_vercmp("1.0a-1", "1.0-1"), -1);
    }

    #[test]
    fn vercmp_documented_separator_and_tail_invariants() {
        // Invariants stated in arch-vercmp.ts's own documentation.
        assert_eq!(arch_vercmp("2___a", "2_a"), 1); // longer separator run is newer
        assert_eq!(arch_vercmp("1.0~rc1", "1.0rc1"), 1);
        assert_eq!(arch_vercmp("1.5.a", "1.5"), 1); // separator-prefix leftover wins
        assert_eq!(arch_vercmp("1.5", "1.5.a"), -1);
        assert_eq!(arch_vercmp("1.5", "1.5b"), 1); // alpha leftover loses
        assert_eq!(arch_vercmp("1.5b", "1.5"), -1);
        assert_eq!(raw_ver_cmp(b"abc", b"abd"), -1);
        assert_eq!(trim_leading_zeros(b"0007"), b"7");
    }

    // ---- validation tables ------------------------------------------------------

    #[test]
    fn pkgname_pkgver_arch_tokens_validate() {
        assert!(is_valid_arch_pkg_name("foo-bar"));
        assert!(is_valid_arch_pkg_name("python-attrs@2"));
        assert!(!is_valid_arch_pkg_name("-bad"));
        assert!(is_valid_arch_pkg_ver("1.2.3-1"));
        assert!(is_valid_arch_pkg_ver("2:1.0-3"));
        assert!(!is_valid_arch_pkg_ver("bad ver"));
        assert!(is_valid_arch_arch("x86_64"));
        assert!(is_valid_arch_arch("any"));
        assert!(!is_valid_arch_arch("bad/arch"));
        assert!(is_valid_arch_repo("core"));
        assert!(!is_valid_arch_repo("bad repo"));
    }

    #[test]
    fn pkg_files_only_accept_zst_xz_without_separators() {
        assert!(is_arch_pkg_file("foo-1.2.3-1-x86_64.pkg.tar.zst"));
        assert!(is_arch_pkg_file("foo-1.2.3-1-x86_64.pkg.tar.xz"));
        assert!(!is_arch_pkg_file("foo-1.2.3-1-x86_64.pkg.tar.gz"));
        assert!(!is_arch_pkg_file("a/b.pkg.tar.zst"));
        assert!(!is_arch_pkg_file("foo.db"));
        assert!(!is_valid_pkg_file_param(""));
        assert!(!is_valid_pkg_file_param(&"x".repeat(513)));
    }

    // ---- filename splitting -------------------------------------------------------

    #[test]
    fn pkg_filenames_split_from_the_right() {
        assert_eq!(
            parse_arch_pkg_filename("foo-1.2.3-1-x86_64.pkg.tar.zst"),
            Some(PkgFileNameParts {
                pkgname: "foo".into(),
                pkgver: "1.2.3-1".into(),
                arch: "x86_64".into(),
            })
        );
        // A hyphenated package name is preserved (only the trailing
        // ver-rel-arch split).
        assert_eq!(
            parse_arch_pkg_filename("my-cool-pkg-2.0-3-aarch64.pkg.tar.xz"),
            Some(PkgFileNameParts {
                pkgname: "my-cool-pkg".into(),
                pkgver: "2.0-3".into(),
                arch: "aarch64".into(),
            })
        );
        assert_eq!(parse_arch_pkg_filename("notapackage.txt"), None);
        assert_eq!(parse_arch_pkg_filename("foo.pkg.tar.zst"), None);
    }

    #[test]
    fn pkg_filename_round_trips() {
        let file = arch_pkg_file_name("foo", "1.2.3-1", "x86_64");
        assert_eq!(file, "foo-1.2.3-1-x86_64.pkg.tar.zst");
        assert_eq!(
            parse_arch_pkg_filename(&file),
            Some(PkgFileNameParts {
                pkgname: "foo".into(),
                pkgver: "1.2.3-1".into(),
                arch: "x86_64".into(),
            })
        );
    }

    // ---- .PKGINFO text ------------------------------------------------------------

    #[test]
    fn pkginfo_reads_fields_accumulates_depends_ignores_comments_unknowns() {
        let info = parse_pkginfo_text(
            [
                "# Generated by makepkg",
                "pkgname = foo",
                "pkgver = 1.2.3-1",
                "pkgdesc = A demo package",
                "arch = x86_64",
                "url = https://example.test",
                "depend = bar",
                "depend = baz>=1.0",
                "",
                "size = 4096",
            ]
            .join("\n")
            .as_str(),
        );
        assert_eq!(
            info,
            ArchPkgInfo {
                pkgname: Some("foo".into()),
                pkgver: Some("1.2.3-1".into()),
                arch: Some("x86_64".into()),
                pkgdesc: Some("A demo package".into()),
                depends: vec!["bar".into(), "baz>=1.0".into()],
                ..ArchPkgInfo::default()
            }
        );
    }

    #[test]
    fn pkginfo_captures_pkgbase_and_all_relations() {
        let info = parse_pkginfo_text(
            [
                "pkgname = foo",
                "pkgbase = foo-suite",
                "pkgver = 1.2.3-1",
                "arch = x86_64",
                "provides = libfoo.so=1-64",
                "conflict = oldfoo",
                "replaces = ancientfoo",
                "optdepend = bar: extra goodies",
            ]
            .join("\n")
            .as_str(),
        );
        assert_eq!(info.pkgbase.as_deref(), Some("foo-suite"));
        assert_eq!(info.provides, vec!["libfoo.so=1-64"]);
        assert_eq!(info.conflicts, vec!["oldfoo"]);
        assert_eq!(info.replaces, vec!["ancientfoo"]);
        assert_eq!(info.optdepends, vec!["bar: extra goodies"]);
    }

    // ---- persisted metadata ---------------------------------------------------------

    #[test]
    fn meta_round_trips_through_strict_parser() {
        let meta = entry();
        let json = meta_to_json(&meta);
        assert_eq!(parse_arch_version_meta(Some(&json)), Some(meta));
        assert!(parse_arch_version_meta(None).is_none());

        // strictObject: unknown fields reject the whole row.
        let mut unknown = json.clone();
        unknown["extra"] = Value::from(1);
        assert!(parse_arch_version_meta(Some(&unknown)).is_none());

        // Bound violations reject too.
        let mut bad_digest = json;
        bad_digest["blobDigest"] = Value::from("nope");
        assert!(parse_arch_version_meta(Some(&bad_digest)).is_none());
    }

    // ---- desc / sync DB generation ---------------------------------------------------

    /// Walk an uncompressed tar, returning entry name -> text body (plain name).
    fn tar_files(tar: &[u8]) -> std::collections::HashMap<String, String> {
        let mut files = std::collections::HashMap::new();
        let mut offset = 0usize;
        while offset + 512 <= tar.len() {
            let header = &tar[offset..offset + 512];
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let name_end = header.iter().take(100).position(|b| *b == 0).unwrap_or(100);
            let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
            if name.is_empty() {
                break;
            }
            let mut size_str = String::new();
            for code in header.iter().take(136).skip(124).copied() {
                if code == 0 || code == 0x20 {
                    continue;
                }
                size_str.push(code as char);
            }
            let size = usize::from_str_radix(size_str.trim_end_matches('\0'), 8).unwrap();
            let data_start = offset + 512;
            if size > 0 {
                files.insert(
                    name,
                    String::from_utf8_lossy(&tar[data_start..data_start + size]).into_owned(),
                );
            }
            offset = data_start + size.div_ceil(512) * 512;
        }
        files
    }

    /// Like `tar_files`, but reconstructs full paths from ustar prefix + name.
    fn ustar_files(tar: &[u8]) -> std::collections::HashMap<String, String> {
        let field = |header: &[u8], at: usize, len: usize| {
            let end = header[at..at + len].iter().position(|b| *b == 0).unwrap_or(len);
            String::from_utf8_lossy(&header[at..at + end]).into_owned()
        };
        let mut files = std::collections::HashMap::new();
        let mut offset = 0usize;
        while offset + 512 <= tar.len() {
            let header = &tar[offset..offset + 512];
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let name = field(header, 0, 100);
            if name.is_empty() {
                break;
            }
            let prefix = field(header, 345, 155);
            let full_name = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let mut size_str = String::new();
            for code in header.iter().take(136).skip(124).copied() {
                if code == 0 || code == 0x20 {
                    continue;
                }
                size_str.push(code as char);
            }
            let size = usize::from_str_radix(size_str.trim_end_matches('\0'), 8).unwrap();
            let data_start = offset + 512;
            if size > 0 {
                files.insert(
                    full_name,
                    String::from_utf8_lossy(&tar[data_start..data_start + size]).into_owned(),
                );
            }
            offset = data_start + size.div_ceil(512) * 512;
        }
        files
    }

    #[test]
    fn desc_renders_expected_key_sections() {
        let desc = build_desc_file(&entry());
        assert!(desc.contains("%FILENAME%\nfoo-1.2.3-1-x86_64.pkg.tar.zst\n"));
        assert!(desc.contains("%NAME%\nfoo\n"));
        assert!(desc.contains("%VERSION%\n1.2.3-1\n"));
        assert!(desc.contains("%DESC%\ndemo package\n"));
        assert!(desc.contains("%CSIZE%\n4096\n"));
        assert!(desc.contains(&format!("%SHA256SUM%\n{}\n", "a".repeat(64))));
        assert!(desc.contains("%DEPENDS%\nbar\nbaz>=1.0\n"));
    }

    #[test]
    fn desc_omits_empty_depends_and_absent_description() {
        let mut bare = entry();
        bare.depends = Vec::new();
        bare.pkgdesc = None;
        let desc = build_desc_file(&bare);
        assert!(!desc.contains("%DEPENDS%"));
        assert!(!desc.contains("%DESC%"));
    }

    #[test]
    fn desc_emits_base_and_relations_when_present() {
        let mut split = entry();
        split.pkgbase = Some("foo-suite".into());
        split.provides = Some(vec!["libfoo.so=1-64".into()]);
        split.conflicts = Some(vec!["oldfoo".into()]);
        split.replaces = Some(vec!["ancientfoo".into()]);
        split.optdepends = Some(vec!["bar: extras".into()]);
        let desc = build_desc_file(&split);
        assert!(desc.contains("%BASE%\nfoo-suite\n"));
        assert!(desc.contains("%PROVIDES%\nlibfoo.so=1-64\n"));
        assert!(desc.contains("%CONFLICTS%\noldfoo\n"));
        assert!(desc.contains("%REPLACES%\nancientfoo\n"));
        assert!(desc.contains("%OPTDEPENDS%\nbar: extras\n"));
    }

    #[test]
    fn desc_omits_base_and_relations_when_absent_or_empty() {
        let desc = build_desc_file(&entry());
        assert!(!desc.contains("%BASE%"));
        assert!(!desc.contains("%PROVIDES%"));
        assert!(!desc.contains("%CONFLICTS%"));
        assert!(!desc.contains("%REPLACES%"));
        assert!(!desc.contains("%OPTDEPENDS%"));
    }

    #[test]
    fn db_tar_contains_one_desc_entry_per_package_without_directory_entries() {
        let tar = build_db_tar(&[entry()]);
        let files = tar_files(&tar);
        let desc = files.get("foo-1.2.3-1/desc").expect("desc entry present");
        assert!(desc.contains("%FILENAME%"));
        assert!(!files.contains_key("foo-1.2.3-1/"));
    }

    #[test]
    fn long_pkg_paths_round_trip_via_the_ustar_prefix_field() {
        // A path longer than the 100-byte ustar `name` field must be split into
        // the `prefix` field rather than truncated, and a standard reader must
        // recover it.
        let long_name = "x".repeat(120);
        let mut long = entry();
        long.pkgname = long_name.clone();
        let tar = build_db_tar(&[long]);
        let files = ustar_files(&tar);
        assert!(files.contains_key(&format!("{long_name}-1.2.3-1/desc")));
    }

    #[test]
    fn build_arch_db_is_deterministic_and_gzip_round_trips() {
        let mut second = entry();
        second.pkgname = "alpha".into();
        second.pkgver = "9.9.9-1".into();
        let a = build_arch_db(&[entry(), second.clone()]);
        let b = build_arch_db(&[second, entry()]);
        // Sorting makes the bytes order-independent for identical input sets.
        assert_eq!(a.gz, b.gz);
        // The gz inflates back to the exact tar bytes.
        let mut decoder = flate2::read::GzDecoder::new(a.gz.as_slice());
        let mut inflated = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut inflated).unwrap();
        assert_eq!(inflated, a.tar);
        let files = tar_files(&a.tar);
        assert!(files.contains_key("alpha-9.9.9-1/desc"));
        assert!(files.contains_key("foo-1.2.3-1/desc"));
    }

    // ---- package archive reading ---------------------------------------------------

    /// Build a tar stream whose first member is a `.PKGINFO` with the given body
    /// (port of arch-fixtures.ts buildPkgInfoTar).
    fn fixture_tar_header(name: &str, size: usize) -> Vec<u8> {
        tar_header(name, size, b'0').unwrap().to_vec()
    }

    fn fixture_pkg_info_tar(pkginfo: &str) -> Vec<u8> {
        let body = pkginfo.as_bytes();
        let pad = (512 - (body.len() % 512)) % 512;
        let mut tar = fixture_tar_header(".PKGINFO", body.len());
        tar.extend_from_slice(body);
        tar.extend(std::iter::repeat_n(0u8, pad));
        tar.extend(std::iter::repeat_n(0u8, 1024));
        tar
    }

    #[test]
    fn read_pkg_info_reports_unsupported_compression_for_xz_magic() {
        let xz = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0, 0, 0, 0];
        assert_eq!(read_pkg_info(&xz), Err(PkgInfoFailure::UnsupportedCompression));
        // zstd frames report unsupported too (no decoder in the frozen deps).
        let zst = [0x28, 0xb5, 0x2f, 0xfd, 0, 0];
        assert_eq!(read_pkg_info(&zst), Err(PkgInfoFailure::UnsupportedCompression));
    }

    #[test]
    fn read_pkg_info_reports_malformed_for_non_archive_bytes() {
        assert_eq!(read_pkg_info(&[1, 2, 3, 4]), Err(PkgInfoFailure::Malformed));
        assert_eq!(read_pkg_info(&[]), Err(PkgInfoFailure::Malformed));
        // A plain (uncompressed) tar still parses — the tar walk needs no
        // decompressor, mirroring TS behavior for uncompressed members.
        let tar = fixture_pkg_info_tar("pkgname = foo\npkgver = 1.2.3-1\narch = x86_64\n");
        let info = read_pkg_info(&tar).expect("parses");
        assert_eq!(info.pkgname.as_deref(), Some("foo"));
    }

    // ---- publish planning -------------------------------------------------------------

    #[test]
    fn publish_plan_falls_back_to_filename_identity_for_compressed_archives() {
        // An xz-magic stub can't be inflated here, so identity comes from the
        // filename and dependencies are unavailable (empty) — exactly the TS
        // fallback path.
        let xz = [0xfdu8, 0x37, 0x7a, 0x58, 0x5a, 0x00];
        let plan = parse_arch_publish_request("foo-1.2.3-1-x86_64.pkg.tar.xz", &xz)
            .expect("filename fallback publishes");
        assert_eq!(plan.pkgname, "foo");
        assert_eq!(plan.version, "1.2.3-1");
        assert_eq!(plan.metadata.arch, "x86_64");
        assert!(plan.metadata.depends.is_empty());
        assert_eq!(plan.metadata.csize, xz.len() as i64);
    }

    #[test]
    fn publish_plan_reads_identity_from_an_uncompressed_archive() {
        let tar = fixture_pkg_info_tar(
            "pkgname = foo\npkgver = 1.2.3-1\narch = x86_64\npkgdesc = demo\ndepend = bar\n",
        );
        let plan =
            parse_arch_publish_request("foo-1.2.3-1-x86_64.pkg.tar.zst", &tar).expect("parses");
        assert_eq!(plan.pkgname, "foo");
        assert_eq!(plan.metadata.depends, vec!["bar"]);
        assert_eq!(plan.metadata.pkgdesc.as_deref(), Some("demo"));
        assert_eq!(plan.metadata.csize, tar.len() as i64);
    }

    #[test]
    fn publish_plan_rejects_filename_metadata_mismatch_and_empty_bodies() {
        let tar = fixture_pkg_info_tar("pkgname = evil\npkgver = 1.2.3-1\narch = x86_64\n");
        let err = parse_arch_publish_request("foo-1.2.3-1-x86_64.pkg.tar.zst", &tar)
            .expect_err("mismatch rejects");
        assert_eq!(err.error, "package metadata does not match filename");
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);

        let err = parse_arch_publish_request("foo-1.2.3-1-x86_64.pkg.tar.zst", &[])
            .expect_err("empty rejects");
        assert_eq!(err.error, "empty package");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let garbage = [1u8, 2, 3, 4];
        let err = parse_arch_publish_request("foo-1.2.3-1-x86_64.pkg.tar.zst", &garbage)
            .expect_err("garbage rejects");
        assert_eq!(err.error, "malformed package archive");

        let err = parse_arch_publish_request("evil.txt", &garbage).expect_err("bad filename");
        assert_eq!(err.error, "invalid package filename");
    }

    // ---- AUR RPC helpers -----------------------------------------------------------------

    fn aur_meta() -> ArchVersionMeta {
        ArchVersionMeta {
            blob_digest: format!("sha256:{}", "a".repeat(64)),
            sha256: "a".repeat(64),
            filename: "foo-1.2.3-1-x86_64.pkg.tar.zst".into(),
            pkgname: "foo".into(),
            pkgver: "1.2.3-1".into(),
            arch: "x86_64".into(),
            csize: 4096,
            depends: Vec::new(),
            pkgbase: None,
            provides: None,
            conflicts: None,
            replaces: None,
            optdepends: None,
            pkgdesc: None,
        }
    }

    fn pairs_of(query: &str) -> Vec<(String, String)> {
        parse_query_pairs(query)
    }

    #[test]
    fn aur_requested_names_dedupe_preserve_order_and_cap() {
        let names = aur_requested_names(&pairs_of("arg[]=a&arg[]=b&arg[]=a&arg[]=c"));
        assert_eq!(names, ["a", "b", "c"]);

        // TS aur-rpc.test.ts: `arg[]=a&arg[]=&arg=b` → ["a","b"] (single arg=
        // appends); a duplicate single arg= already seen in arg[] is skipped.
        let names = aur_requested_names(&pairs_of("arg[]=a&arg[]=&arg=b"));
        assert_eq!(names, ["a", "b"]);

        let names = aur_requested_names(&pairs_of("arg[]=dup&arg=dup"));
        assert_eq!(names, ["dup"]);

        let many: Vec<String> = (0..AUR_MAX_ARGS + 50).map(|i| format!("pkg{i}")).collect();
        let query = many.iter().map(|name| format!("arg[]={name}")).collect::<Vec<_>>().join("&");
        let names = aur_requested_names(&pairs_of(&query));
        assert_eq!(names.len(), AUR_MAX_ARGS);
        assert_eq!(names[0], "pkg0");
        assert_eq!(names[AUR_MAX_ARGS - 1], format!("pkg{}", AUR_MAX_ARGS - 1));

        // Empty names are skipped.
        assert!(aur_requested_names(&pairs_of("arg[]=&arg[]=x")).join(",") == "x");
    }

    #[test]
    fn aur_search_term_trims_and_defaults_to_none() {
        assert_eq!(aur_search_term(&pairs_of("arg[]=foo")).as_deref(), Some("foo"));
        assert_eq!(aur_search_term(&pairs_of("arg=%20bar%20")).as_deref(), Some("bar"));
        assert_eq!(aur_search_term(&pairs_of("arg=")), None);
        assert_eq!(aur_search_term(&pairs_of("")), None);
    }

    #[test]
    fn matches_aur_search_matches_name_and_optionally_description() {
        let mut meta = aur_meta();
        meta.pkgname = "libBar".into();
        assert!(matches_aur_search(&meta, "bar", "name"));
        assert!(!matches_aur_search(&aur_meta(), "bar", "name"));

        let mut widget = aur_meta();
        widget.pkgdesc = Some("a Widget toolkit".into());
        assert!(matches_aur_search(&widget, "widget", "name-desc"));
        assert!(!matches_aur_search(&widget, "widget", "name"));
    }

    #[test]
    fn aur_response_surfaces_package_base_and_conditional_depends() {
        let mut base = aur_meta();
        base.pkgbase = Some("foo-suite".into());
        let res = build_aur_response("info", &[base]);
        assert_eq!(res.version, 5);
        assert_eq!(res.resultcount, 1);
        assert_eq!(res.results[0].name, "foo");
        assert_eq!(res.results[0].package_base, "foo-suite");

        let mut with_deps = aur_meta();
        with_deps.pkgver = "1.0.0-1".into();
        with_deps.pkgdesc = Some("tool".into());
        with_deps.depends = vec!["bar".into(), "baz".into()];
        let res = build_aur_response("multiinfo", &[with_deps, aur_meta()]);
        assert_eq!(res.response_type, "multiinfo");
        assert_eq!(res.resultcount, 2);
        assert_eq!(res.results[0].id, 1);
        assert_eq!(res.results[0].package_base_id, 1);
        assert_eq!(res.results[0].package_base, "foo");
        assert_eq!(res.results[0].description.as_deref(), Some("tool"));
        assert_eq!(
            res.results[0].depends.as_deref(),
            Some(&["bar".to_string(), "baz".to_string()][..])
        );
        // No depends => the optional Depends field is omitted; null otherwise.
        assert_eq!(res.results[1].id, 2);
        assert_eq!(res.results[1].package_base, "foo");
        assert!(res.results[1].depends.is_none());
        assert!(res.results[1].description.is_none());

        let empty = build_aur_response("search", &[]);
        assert_eq!(empty.resultcount, 0);
        assert!(empty.results.is_empty());
    }

    #[test]
    fn query_pairs_decode_percent_escapes_and_plus_spaces() {
        let pairs = pairs_of("arg%5B%5D=a+b&type=info");
        assert_eq!(pairs[1], ("type".to_string(), "info".to_string()));
        assert_eq!(pairs[0], ("arg[]".to_string(), "a b".to_string()));
    }

    // ---- dependency graph ----------------------------------------------------------------

    #[test]
    fn dependency_graph_strips_version_constraints() {
        let graph = arch_dependency_graph(&serde_json::json!({
            "depends": ["bar", "baz>=1.0", "quux<2", "dup=1", "dup"],
        }));
        assert_eq!(
            graph,
            vec![
                ("bar".to_string(), String::new()),
                ("baz".to_string(), String::new()),
                ("quux".to_string(), String::new()),
                ("dup".to_string(), String::new()),
            ]
        );
        assert!(arch_dependency_graph(&serde_json::json!({})).is_empty());
        assert!(arch_dependency_graph(&serde_json::json!({ "depends": [1] })).is_empty());
    }
}
