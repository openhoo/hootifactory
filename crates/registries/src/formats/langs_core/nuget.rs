//! NuGet v3 repository adapter — port of `packages/registry-nuget/src`.
//!
//! The consumption surface (service index + flat container + registration +
//! search) is spec-compliant. Push accepts the `.nupkg` via `PUT /v3/package`
//! (optionally multipart) and derives id/version from the embedded root
//! `.nuspec` when clients do not provide query parameters. Versions are
//! normalized NuGet-style (build metadata stripped, prerelease lowercased,
//! zero 4th segment dropped); stored packages are immutable and a retention
//! tombstone reserves the version (re-push → 409).
//!
//! Capabilities: `virtualizable` — virtual repos merge member search pages
//! (`/v3/query`) by package id. Deliberate seam deviations: the TS module
//! marks compressible *handlers*; the Rust [`ModuleDescriptor`] seam only
//! carries compressible content types, so nothing is declared here.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};

use bytes::Bytes;
use flate2::read::DeflateDecoder;
use http::{Method, StatusCode, header};
use regex::Regex;
use serde_json::{Map, Value, json};

use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use registry::{
    ArtifactRuleOptions, AssetWriteInput, Capabilities, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, ListVersionsOpts, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageParamOptions, PackageRow, PackageRuleOptions, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteFlags, RouteMatch, ScanProvider, ScanTag, ServeBlobCommonOptions,
    ServeVersionBlobOptions, StoreBlobWithRefInput, VersionRow, VirtualSearchInput, artifact_rule,
    by_params, json_response_with_etag, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_version_blob, text_response_with_etag,
};

/// Async publish-hook seam: an optional shared closure producing a response.
type PublishHook<A> = Option<
    Arc<
        dyn for<'a> Fn(&'a A) -> Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
            + Send
            + Sync,
    >,
>;

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

// ---- nuspec.ts ---------------------------------------------------------------
//
// Minimal reader for the root `.nuspec` metadata in a `.nupkg`. A `.nupkg` is
// a zip; we read the central directory (authoritative sizes/offsets, unlike
// streamed local headers) to locate and inflate the entry.

const MAX_NUSPEC_TAG_CHARS: usize = 16 * 1024;
const MAX_NUSPEC_DEPENDENCIES: usize = 512;
/// Cap shared by the compressed/uncompressed nuspec sizes and the stored
/// `nuspecXml` metadata field (`MAX_NUSPEC_BYTES`).
pub const MAX_NUSPEC_XML_BYTES: usize = 1024 * 1024;

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from(*b.get(o).unwrap_or(&0)) | (u16::from(*b.get(o + 1).unwrap_or(&0)) << 8)
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from(u16le(b, o)) | (u32::from(u16le(b, o + 2)) << 16)
}

/// Raw-inflate a zip entry (`inflateRawSync` with `maxOutputLength`): reads at
/// most `expected + 1` bytes so oversized bombs fail the exact-length check.
fn inflate_nuspec_data(data: &[u8], method: u16, expected_bytes: usize) -> Option<Vec<u8>> {
    if expected_bytes > MAX_NUSPEC_XML_BYTES {
        return None;
    }
    match method {
        0 => {
            if data.len() != expected_bytes || data.len() > MAX_NUSPEC_XML_BYTES {
                return None;
            }
            Some(data.to_vec())
        }
        8 => {
            let mut decoder = DeflateDecoder::new(data).take(expected_bytes as u64 + 1);
            let mut raw = Vec::new();
            decoder.read_to_end(&mut raw).ok()?;
            (raw.len() == expected_bytes && raw.len() <= MAX_NUSPEC_XML_BYTES).then_some(raw)
        }
        _ => None,
    }
}

/// A root-level `*.nuspec` entry name (`^[^/]+\.nuspec$`, case-insensitive).
fn is_root_nuspec_name(name: &str) -> bool {
    if name.contains('/') || name.len() <= ".nuspec".len() {
        return false;
    }
    name[name.len() - ".nuspec".len()..].eq_ignore_ascii_case(".nuspec")
}

/// Extract the raw nuspec XML string from a `.nupkg`, or `None`.
pub fn extract_nuspec_xml(nupkg: &[u8]) -> Option<String> {
    // Locate the End Of Central Directory record (scan back; comment ≤ 0xffff).
    let min = nupkg.len().saturating_sub(22 + 0xffff);
    let start = nupkg.len().checked_sub(22)?;
    let mut eocd = None;
    let mut i = start;
    loop {
        if u32le(nupkg, i) == 0x06054b50 {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;
    let count = u16le(nupkg, eocd + 10);
    let mut p = u32le(nupkg, eocd + 16) as usize;
    for _ in 0..count {
        if u32le(nupkg, p) != 0x02014b50 {
            break;
        }
        let method = u16le(nupkg, p + 10);
        let comp_size = u32le(nupkg, p + 20) as usize;
        let uncomp_size = u32le(nupkg, p + 24) as usize;
        let name_len = u16le(nupkg, p + 28) as usize;
        let extra_len = u16le(nupkg, p + 30) as usize;
        let comment_len = u16le(nupkg, p + 32) as usize;
        let local_off = u32le(nupkg, p + 42) as usize;
        if comp_size > MAX_NUSPEC_XML_BYTES || uncomp_size > MAX_NUSPEC_XML_BYTES {
            return None;
        }
        if p + 46 + name_len + extra_len + comment_len > nupkg.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&nupkg[p + 46..p + 46 + name_len]).into_owned();
        p += 46 + name_len + extra_len + comment_len;
        if !is_root_nuspec_name(&name) {
            continue; // root-level *.nuspec only
        }
        if u32le(nupkg, local_off) != 0x04034b50 {
            return None;
        }
        let data_start = local_off
            + 30
            + usize::from(u16le(nupkg, local_off + 26))
            + usize::from(u16le(nupkg, local_off + 28));
        if data_start > nupkg.len() || data_start + comp_size > nupkg.len() {
            return None;
        }
        let data = &nupkg[data_start..data_start + comp_size];
        return inflate_nuspec_data(data, method, uncomp_size)
            .map(|raw| String::from_utf8_lossy(&raw).into_owned());
    }
    None
}

/// `NuspecDependency`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NuspecDependency {
    pub id: String,
    pub range: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
}

/// `NuspecDependencyGroup`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NuspecDependencyGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_framework: Option<String>,
    pub dependencies: Vec<NuspecDependency>,
}

/// `NuspecMeta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NuspecMeta {
    pub id: String,
    pub version: String,
    pub dependency_groups: Vec<NuspecDependencyGroup>,
}

fn decode_xml(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn is_xml_whitespace(code: char) -> bool {
    matches!(code, ' ' | '\t' | '\n' | '\r')
}

fn is_attr_name_start(code: char) -> bool {
    code.is_ascii_uppercase() || code.is_ascii_lowercase() || code == '_'
}

fn is_attr_name_char(code: char) -> bool {
    is_attr_name_start(code) || code.is_ascii_digit() || code == '.' || code == '-'
}

/// Parse `name="value"` pairs out of a tag source (`attrMap`). Duplicate names
/// keep the LAST occurrence like JS object assignment.
fn attr_map(tag: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = tag.chars().collect();
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut cursor = 0usize;
    while cursor < chars.len() {
        if !is_attr_name_start(chars[cursor]) {
            cursor += 1;
            continue;
        }
        let name_start = cursor;
        cursor += 1;
        while cursor < chars.len() && is_attr_name_char(chars[cursor]) {
            cursor += 1;
        }
        let name: String = chars[name_start..cursor].iter().collect::<String>().to_lowercase();

        while cursor < chars.len() && is_xml_whitespace(chars[cursor]) {
            cursor += 1;
        }
        if chars.get(cursor) != Some(&'=') {
            continue;
        }
        cursor += 1;
        while cursor < chars.len() && is_xml_whitespace(chars[cursor]) {
            cursor += 1;
        }
        let Some(quote) = chars.get(cursor).copied() else { break };
        if quote != '"' && quote != '\'' {
            cursor += 1;
            continue;
        }
        cursor += 1;
        let value_start = cursor;
        let value_end = match chars[value_start..].iter().position(|c| *c == quote) {
            Some(rel) => value_start + rel,
            None => break,
        };
        let value: String = chars[value_start..value_end].iter().collect();
        let name_clone = name.clone();
        if let Some(slot) = attrs.iter_mut().find(|(k, _)| *k == name_clone) {
            slot.1 = decode_xml(&value);
        } else {
            attrs.push((name, decode_xml(&value)));
        }
        cursor = value_end + 1;
    }
    attrs
}

fn attr_value<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

struct ScannedTag {
    name: String,
    source: String,
    closing: bool,
    self_closing: bool,
}

fn scan_xml_tags(xml: &str) -> Vec<ScannedTag> {
    let mut tags = Vec::new();
    let bytes = xml.as_bytes();
    let mut cursor = 0usize;
    while let Some(start_rel) = find_sub(bytes, b"<", cursor) {
        let Some(end_rel) = find_sub(bytes, b">", start_rel + 1) else { break };
        cursor = end_rel + 1;

        if end_rel - start_rel + 1 > MAX_NUSPEC_TAG_CHARS {
            continue;
        }
        let body = xml[start_rel + 1..end_rel].trim();
        if body.is_empty() || body.starts_with('!') || body.starts_with('?') {
            continue;
        }

        let closing = body.starts_with('/');
        let tag_body = if closing { body[1..].trim_start() } else { body.trim_start() };
        let name_end = tag_body
            .char_indices()
            .find(|(_, c)| c.is_whitespace() || *c == '/' || *c == '>')
            .map(|(i, _)| i);
        let name = match name_end {
            Some(cut) => &tag_body[..cut],
            None => tag_body,
        }
        .to_lowercase();
        if name.is_empty() {
            continue;
        }

        tags.push(ScannedTag {
            name,
            source: format!("<{body}>"),
            closing,
            self_closing: !closing && tag_body.ends_with('/'),
        });
    }
    tags
}

fn dependency_from_tag(tag: &str) -> Option<NuspecDependency> {
    let attrs = attr_map(tag);
    let id = attr_value(&attrs, "id")?.trim();
    let range = attr_value(&attrs, "version")?.trim();
    if id.is_empty() || range.is_empty() {
        return None;
    }
    Some(NuspecDependency {
        id: id.to_string(),
        range: range.to_string(),
        include: attr_value(&attrs, "include").map(str::to_string),
        exclude: attr_value(&attrs, "exclude").map(str::to_string),
    })
}

/// `parseDependencies`: walk `<dependencies>` until its close, collecting
/// group-less dependencies first and non-empty `<group>` buckets after.
/// Returns `None` when more than `MAX_NUSPEC_DEPENDENCIES` dependency tags are
/// processed.
fn parse_dependencies(xml: &str) -> Option<Vec<NuspecDependencyGroup>> {
    let mut in_dependencies = false;
    let mut processed_dependency_tags = 0usize;
    let mut direct_dependencies: Vec<NuspecDependency> = Vec::new();
    let mut groups: Vec<NuspecDependencyGroup> = Vec::new();
    let mut current_group: Option<NuspecDependencyGroup> = None;

    for tag in scan_xml_tags(xml) {
        if !in_dependencies {
            if !tag.closing && tag.name == "dependencies" {
                in_dependencies = true;
            }
            continue;
        }
        if tag.closing && tag.name == "dependencies" {
            break;
        }

        if !tag.closing && tag.name == "group" {
            processed_dependency_tags += 1;
            if processed_dependency_tags > MAX_NUSPEC_DEPENDENCIES {
                return None;
            }
            let attrs = attr_map(&tag.source);
            current_group = Some(NuspecDependencyGroup {
                target_framework: attr_value(&attrs, "targetframework").map(str::to_string),
                dependencies: Vec::new(),
            });
            if tag.self_closing {
                current_group = None;
            }
            continue;
        }
        if tag.closing && tag.name == "group" {
            if let Some(group) = current_group.take()
                && !group.dependencies.is_empty()
            {
                groups.push(group);
            }
            continue;
        }
        if !tag.closing && tag.name == "dependency" {
            processed_dependency_tags += 1;
            if processed_dependency_tags > MAX_NUSPEC_DEPENDENCIES {
                return None;
            }
            if let Some(dep) = dependency_from_tag(&tag.source) {
                match &mut current_group {
                    Some(group) => group.dependencies.push(dep),
                    None => {
                        // The addDependency counter covers direct deps too.
                        processed_dependency_tags += 1;
                        if processed_dependency_tags > MAX_NUSPEC_DEPENDENCIES {
                            return None;
                        }
                        direct_dependencies.push(dep);
                    }
                }
            }
        }
    }

    if !direct_dependencies.is_empty() {
        groups.insert(
            0,
            NuspecDependencyGroup { target_framework: None, dependencies: direct_dependencies },
        );
    }
    Some(groups)
}

/// Extract NuGet package metadata from a `.nupkg`'s nuspec, or `None` if it
/// can't be parsed.
pub fn extract_nuspec_meta(nupkg: &[u8]) -> Option<NuspecMeta> {
    static ID_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"(?i)<id>\s*([^<]+?)\s*</id>"));
    static VERSION_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"(?i)<version>\s*([^<]+?)\s*</version>"));
    let xml = extract_nuspec_xml(nupkg)?;
    let id = ID_RE.captures(&xml)?.get(1)?.as_str();
    let version = VERSION_RE.captures(&xml)?.get(1)?.as_str();
    if id.is_empty() || version.is_empty() {
        return None;
    }
    let dependency_groups = parse_dependencies(&xml)?;
    Some(NuspecMeta {
        id: id.trim().to_string(),
        version: version.trim().to_string(),
        dependency_groups,
    })
}

// ---- nuget-validation.ts -----------------------------------------------------

/// `PACKAGE_ID_RE`: ASCII alnum start, then alnum/`.`/`_`/`-`.
fn is_valid_package_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_uppercase() || c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| {
        c.is_ascii_uppercase()
            || c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || matches!(c, '.' | '_' | '-')
    })
}

/// `PACKAGE_FILE_RE`: safe basename ending `.nupkg`/`.nuspec`,
/// case-insensitive.
fn is_valid_package_file(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    [".nupkg", ".nuspec"].iter().any(|suffix| {
        lower.len() > suffix.len()
            && lower.ends_with(suffix)
            && !lower[..lower.len() - suffix.len()].contains(['/', '\\'])
    })
}

/// Build a `parseRegistryInput`-shaped error: HTTP status + registry code +
/// message, detail carrying the zod issue tree under the offending field.
fn input_error(
    status: StatusCode,
    code: RegistryErrorCode,
    message: &str,
    field: &str,
    issue_message: &str,
) -> RegistryError {
    RegistryError::new(status, code, message).with_detail(json!({
        "formErrors": [],
        "fieldErrors": {},
        "properties": { field: [{ "code": "custom", "path": [], "message": issue_message }] },
    }))
}

type IdErrorFactory = fn(&str) -> RegistryError;

/// `NugetIdSchema`: trim, 1..=128 chars, id charset. Returns the trimmed id.
pub fn parse_nuget_id(value: &str, make_error: IdErrorFactory) -> Result<String, RegistryError> {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty() && trimmed.len() <= 128 && is_valid_package_id(trimmed);
    if !valid {
        return Err(make_error("invalid NuGet package id"));
    }
    Ok(trimmed.to_string())
}

/// `NugetFileSchema`: 1..=512 chars + filename charset check.
pub fn parse_nuget_file(value: &str, message: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 512 || !is_valid_package_file(value) {
        return Err(input_error(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            message,
            "file",
            "invalid NuGet package filename",
        ));
    }
    Ok(value.to_string())
}

fn invalid_package_version_error() -> RegistryError {
    input_error(
        StatusCode::NOT_FOUND,
        RegistryErrorCode::ManifestUnknown,
        "invalid package version",
        "version",
        "invalid NuGet package version",
    )
}

/// `NugetVersionInputSchema`: trim, 1..=256, must normalize. Returns the
/// trimmed original (normalization happens separately).
pub fn parse_nuget_version_input(value: &str) -> Result<String, RegistryError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || normalize_nuget_version(trimmed).is_none() {
        return Err(invalid_package_version_error());
    }
    Ok(trimmed.to_string())
}

fn valid_prerelease(prerelease: &str) -> bool {
    prerelease
        .split('.')
        .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// NuGet version normalization: drop build metadata, lowercase the prerelease,
/// pad the numeric core to three segments and drop a zero 4th segment.
pub fn normalize_nuget_version(version: &str) -> Option<String> {
    let mut normalized = version.trim();
    if normalized.is_empty() {
        return None;
    }
    if let Some(plus) = normalized.find('+') {
        normalized = &normalized[..plus];
    }

    let dash = normalized.find('-');
    let core = match dash {
        Some(cut) => &normalized[..cut],
        None => normalized,
    };
    let prerelease_raw = dash.map(|cut| &normalized[cut + 1..]).unwrap_or("");
    if dash.is_some() && prerelease_raw.is_empty() {
        return None;
    }
    if !prerelease_raw.is_empty() && !valid_prerelease(prerelease_raw) {
        return None;
    }

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() > 4
        || parts.iter().any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }

    let mut numbers: Vec<String> =
        parts.iter().map(|part| part.parse::<u64>().unwrap_or(0).to_string()).collect();
    while numbers.len() < 3 {
        numbers.push("0".to_string());
    }
    if numbers.len() == 4 && numbers[3] == "0" {
        numbers.pop();
    }

    let prerelease = if prerelease_raw.is_empty() {
        String::new()
    } else {
        format!("-{}", prerelease_raw.to_lowercase())
    };
    Some(format!("{}{}", numbers.join("."), prerelease))
}

/// `isPrereleaseNugetVersion`.
pub fn is_prerelease_nuget_version(version: &str) -> bool {
    version.contains('-')
}

/// `isSemVer2NugetVersion`: build metadata or dotted prerelease marks a
/// SemVer-2.0.0 version.
pub fn is_semver2_nuget_version(version: &str) -> bool {
    let normalized = version.trim();
    if normalized.contains('+') {
        return true;
    }
    normalized.find('-').is_some_and(|cut| normalized[cut + 1..].contains('.'))
}

fn is_strict_numeric(s: &str) -> bool {
    s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    let max = aa.len().max(bb.len());
    for i in 0..max {
        let Some(x) = aa.get(i) else { return std::cmp::Ordering::Less };
        let Some(y) = bb.get(i) else { return std::cmp::Ordering::Greater };
        let x_number = is_strict_numeric(x);
        let y_number = is_strict_numeric(y);
        if x_number && y_number {
            let ord = x.parse::<u64>().unwrap_or(0).cmp(&y.parse::<u64>().unwrap_or(0));
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        } else if x_number != y_number {
            // Numeric identifiers always have lower precedence.
            return if x_number { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
        } else if x != y {
            return x.cmp(y);
        }
    }
    std::cmp::Ordering::Equal
}

fn normalized_core_numbers(core: &str) -> Vec<u64> {
    core.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect()
}

fn split_nuget_version(version: &str) -> (Vec<u64>, Option<&str>) {
    match version.find('-') {
        Some(cut) => (normalized_core_numbers(&version[..cut]), Some(&version[cut + 1..])),
        None => (normalized_core_numbers(version), None),
    }
}

/// Compare two NORMALIZED NuGet versions (numeric core; a release outranks its
/// prerelease). Mirrors the TS `-1/0/1` contract via `Ordering`.
pub fn compare_nuget_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (core_a, pre_a) = split_nuget_version(a);
    let (core_b, pre_b) = split_nuget_version(b);
    let max_core = core_a.len().max(core_b.len());
    for i in 0..max_core {
        let pa = core_a.get(i).copied().unwrap_or(0);
        let pb = core_b.get(i).copied().unwrap_or(0);
        if pa != pb {
            return pa.cmp(&pb);
        }
    }
    match (pre_a.is_some(), pre_b.is_some()) {
        (false, true) => std::cmp::Ordering::Greater,
        (true, false) => std::cmp::Ordering::Less,
        (true, true) => compare_prerelease(pre_a.unwrap_or(""), pre_b.unwrap_or("")),
        (false, false) => std::cmp::Ordering::Equal,
    }
}

/// `escapeXml` for the fallback nuspec projection.
pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

// ---- stored metadata (port of NugetVersionMetaSchema / parseNugetVersionMeta)

/// Per-version metadata persisted on publish (`NugetVersionMeta`;
/// `strictObject`: unknown keys are rejected on read).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NugetVersionMeta {
    pub nupkg_digest: String,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semver2: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_groups: Option<Vec<NuspecDependencyGroup>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nuspec_xml: Option<String>,
}

/// `Sha256DigestSchema`: canonical `sha256:<64 lowercase hex>`.
fn is_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `parseNugetVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_nuget_version_meta(value: &Value) -> Option<NugetVersionMeta> {
    let meta: NugetVersionMeta = serde_json::from_value(value.clone()).ok()?;
    if !is_sha256_digest(&meta.nupkg_digest) {
        return None;
    }
    if meta.file.is_empty() || meta.file.len() > 512 || !is_valid_package_file(&meta.file) {
        return None;
    }
    if meta.display_id.as_deref().is_some_and(|display| {
        display.is_empty() || display.len() > 128 || !is_valid_package_id(display)
    }) {
        return None;
    }
    if let Some(groups) = &meta.dependency_groups {
        if groups.len() > 512 {
            return None;
        }
        for group in groups {
            if group
                .target_framework
                .as_deref()
                .is_some_and(|tfm| tfm.is_empty() || tfm.len() > 256)
                || group.dependencies.len() > 512
            {
                return None;
            }
            for dep in &group.dependencies {
                if dep.id.is_empty()
                    || dep.id.len() > 128
                    || !is_valid_package_id(&dep.id)
                    || dep.range.is_empty()
                    || dep.range.len() > 512
                    || dep.include.as_deref().is_some_and(|v| v.is_empty() || v.len() > 512)
                    || dep.exclude.as_deref().is_some_and(|v| v.is_empty() || v.len() > 512)
                {
                    return None;
                }
            }
        }
    }
    if meta.nuspec_xml.as_deref().is_some_and(|xml| xml.len() > MAX_NUSPEC_XML_BYTES) {
        return None;
    }
    Some(meta)
}

fn metadata_to_json(meta: &NugetVersionMeta) -> Value {
    serde_json::to_value(meta).unwrap_or(Value::Null)
}

// ---- shared response / IO helpers ---------------------------------------------

/// Plain-JSON status response for publish validation failures (the TS handlers
/// answer `Response.json({ error }, { status })`, NOT the module envelope).
fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    res
}

fn empty_body_response(status: StatusCode) -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = status;
    res
}

async fn collect_body(req: &mut RegistryRequest) -> Result<Bytes, RegistryError> {
    let body = std::mem::replace(req.body_mut(), axum::body::Body::empty());
    let bytes = axum::body::to_bytes(body, usize::MAX).await.map_err(|err| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::Unsupported,
            format!("request body read failed: {err}"),
        )
    })?;
    Ok(bytes)
}
/// Drain a response body to text (member search bodies are small documents).
async fn response_text(mut response: RegistryResponse) -> Option<String> {
    let body = std::mem::replace(response.body_mut(), axum::body::Body::empty());
    let bytes = axum::body::to_bytes(body, usize::MAX).await.ok()?;
    String::from_utf8(bytes.to_vec()).ok()
}

/// Percent-decoded query pairs (URLSearchParams semantics: `+` is a space).
fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(query) = query else { return Vec::new() };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_query_component(key), decode_query_component(value))
        })
        .collect()
}

fn decode_query_component(raw: &str) -> String {
    percent_encoding::percent_decode_str(&raw.replace('+', " ")).decode_utf8_lossy().into_owned()
}

fn encode_query_component(raw: &str) -> String {
    percent_encoding::utf8_percent_encode(raw, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn query_param<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// `boundedSearchInteger`: fallback on absent/non-finite/below-min input,
/// truncate toward zero, clamp to the optional max.
fn bounded_search_integer(raw: Option<&str>, fallback: i64, min: i64, max: Option<i64>) -> i64 {
    let Some(raw) = raw else { return fallback };
    let Ok(parsed) = raw.parse::<f64>() else { return fallback };
    if !parsed.is_finite() {
        return fallback;
    }
    let integer = parsed.trunc() as i64;
    if integer < min {
        return fallback;
    }
    max.map_or(integer, |max| integer.min(max))
}

/// Byte `indexOf` over a slice.
fn find_sub(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|w| w == needle).map(|rel| rel + from)
}

// ---- multipart (the SDK bits nuget-publish uses) ------------------------------

/// `MultipartContentTypeSchema`: ≤512 chars carrying a boundary parameter.
fn validate_multipart_content_type(ct: &str) -> Result<(), RegistryError> {
    if ct.len() <= 512 && multipart_boundary(ct).is_some() {
        Ok(())
    } else {
        Err(input_error(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid multipart content-type",
            "content-type",
            "multipart boundary is required",
        ))
    }
}

/// Extract the `boundary` parameter from a multipart content-type value
/// (`multipartBoundary`).
fn multipart_boundary(content_type: &str) -> Option<String> {
    static BOUNDARY_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r#"(?i)(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))"#));
    let caps = BOUNDARY_RE.captures(content_type)?;
    caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str().trim().to_string())
}

struct MultipartPart {
    headers: String,
    /// Half-open byte range of the part body inside the original buffer
    /// (mirrors the zero-copy TS view).
    body: std::ops::Range<usize>,
}

/// `parseMultipartParts`: split a multipart body into parts; `None` when the
/// body is malformed relative to its declared boundary.
fn parse_multipart_parts(content_type: &str, body: &[u8]) -> Option<Vec<MultipartPart>> {
    let boundary = multipart_boundary(content_type)?;
    let marker = format!("--{boundary}");
    let delimiter = format!("\r\n--{boundary}");

    let mut parts = Vec::new();
    let mut cursor = find_sub(body, marker.as_bytes(), 0)?;
    loop {
        cursor += marker.len();
        // A trailing "--" marks the closing boundary.
        if body.get(cursor) == Some(&b'-') && body.get(cursor + 1) == Some(&b'-') {
            break;
        }
        // The boundary is followed by CRLF before the part headers.
        if find_sub(body, b"\r\n", cursor) != Some(cursor) {
            return None;
        }
        cursor += 2;

        let header_end = find_sub(body, b"\r\n\r\n", cursor)?;
        let headers = String::from_utf8_lossy(&body[cursor..header_end]).into_owned();
        let data_start = header_end + 4;
        let next = find_sub(body, delimiter.as_bytes(), data_start)?;

        parts.push(MultipartPart { headers, body: data_start..next });
        // Re-enter at the start of the following `--boundary` marker.
        cursor = next + 2;
    }
    Some(parts)
}

/// `extractMultipartFile` with the default predicate: the first part whose
/// header block carries a `content-disposition:`.
fn extract_multipart_file(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
    let parts = parse_multipart_parts(content_type, body)?;
    for part in parts {
        if part.headers.to_ascii_lowercase().contains("content-disposition:") {
            return Some(body[part.body].to_vec());
        }
    }
    None
}

// ---- nuget-publish.ts ---------------------------------------------------------

/// Publish failure carrying the TS `{ error, status }` shape.
#[derive(Debug)]
pub struct NugetPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// Metadata projected onto the published version before the digest is known
/// (`Omit<NugetVersionMeta, "nupkgDigest">`).
#[derive(Clone, Debug)]
pub struct PublishedMetadata {
    file: String,
    display_id: String,
    listed: bool,
    semver2: bool,
    dependency_groups: Vec<NuspecDependencyGroup>,
    nuspec_xml: Option<String>,
}

impl PublishedMetadata {
    fn into_stored(self, digest: String) -> NugetVersionMeta {
        NugetVersionMeta {
            nupkg_digest: digest,
            file: self.file,
            display_id: Some(self.display_id),
            listed: Some(self.listed),
            semver2: Some(self.semver2),
            dependency_groups: Some(self.dependency_groups),
            nuspec_xml: self.nuspec_xml,
        }
    }
}

/// A validated publish plan (`NugetPublishPlan`).
#[derive(Debug)]
pub struct NugetPublishPlan {
    pub id: String,
    pub lower_id: String,
    pub version: String,
    pub file: String,
    pub bytes: Bytes,
    pub metadata: PublishedMetadata,
}

/// Read the package bytes: raw body unless multipart/form-data, in which case
/// the first disposition-bearing part is extracted (`readNugetPackageBytes`).
async fn read_nuget_package_bytes(
    req: &mut RegistryRequest,
) -> Result<Result<Bytes, NugetPublishError>, RegistryError> {
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !content_type.contains("multipart/form-data") {
        return Ok(Ok(collect_body(req).await?));
    }
    if let Err(err) = validate_multipart_content_type(&content_type) {
        return Ok(Err(NugetPublishError { error: err.message, status: err.status }));
    }
    let body = collect_body(req).await?;
    match extract_multipart_file(&content_type, &body) {
        Some(bytes) => Ok(Ok(Bytes::from(bytes))),
        None => Ok(Err(NugetPublishError {
            error: "missing package".to_string(),
            status: StatusCode::BAD_REQUEST,
        })),
    }
}

/// Parse a `PUT /v3/package` push into a validated plan
/// (`parseNugetPublishRequest`). Query params are optional; the nuspec wins
/// when absent. Outer `Result` carries protocol errors (module envelope),
/// inner `Result` the plain `{ error }` publish failures.
pub async fn parse_nuget_publish_request(
    req: &mut RegistryRequest,
) -> Result<Result<NugetPublishPlan, NugetPublishError>, RegistryError> {
    let pairs = query_pairs(req.uri().query());

    // `NugetPublishQuerySchema` (strictObject): optional id/version.
    if let Some(raw) = query_param(&pairs, "id") {
        let bad = |_: &str| {
            input_error(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::ManifestInvalid,
                "invalid publish query",
                "id",
                "invalid NuGet package id",
            )
        };
        if let Err(err) = parse_nuget_id(raw, bad) {
            return Ok(Err(NugetPublishError { error: err.message, status: err.status }));
        }
    }
    if let Some(raw) = query_param(&pairs, "version")
        && parse_nuget_version_input(raw).is_err()
    {
        return Ok(Err(NugetPublishError {
            error: "invalid publish query".to_string(),
            status: StatusCode::BAD_REQUEST,
        }));
    }

    let bytes = match read_nuget_package_bytes(req).await? {
        Ok(bytes) => bytes,
        Err(err) => return Ok(Err(err)),
    };

    let nuspec = extract_nuspec_meta(&bytes);
    let nuspec_xml = extract_nuspec_xml(&bytes);
    let Some(nuspec) = nuspec else {
        return Ok(Err(NugetPublishError {
            error: "could not determine package id and version".to_string(),
            status: StatusCode::BAD_REQUEST,
        }));
    };

    let invalid_id = |_: &str| {
        input_error(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid nuspec package id",
            "id",
            "invalid NuGet package id",
        )
    };
    let nuspec_id = match parse_nuget_id(&nuspec.id, invalid_id) {
        Ok(id) => id,
        Err(err) => return Ok(Err(NugetPublishError { error: err.message, status: err.status })),
    };

    let query_id = query_param(&pairs, "id");
    if let Some(query_id) = query_id
        && query_id.to_lowercase() != nuspec_id.to_lowercase()
    {
        return Ok(Err(NugetPublishError {
            error: "package id does not match nuspec".to_string(),
            status: StatusCode::BAD_REQUEST,
        }));
    }

    let normalized_nuspec_version = normalize_nuget_version(&nuspec.version);
    let normalized_query_version = match query_param(&pairs, "version") {
        Some(raw) => normalize_nuget_version(raw),
        None => normalized_nuspec_version.clone(),
    };
    let (Some(normalized_nuspec_version), Some(_)) =
        (normalized_nuspec_version, normalized_query_version.clone())
    else {
        return Ok(Err(NugetPublishError {
            error: "invalid package version".to_string(),
            status: StatusCode::BAD_REQUEST,
        }));
    };
    if normalized_query_version.as_deref() != Some(normalized_nuspec_version.as_str()) {
        return Ok(Err(NugetPublishError {
            error: "package version does not match nuspec".to_string(),
            status: StatusCode::BAD_REQUEST,
        }));
    }

    let id = query_id.map_or(nuspec_id, str::to_string);
    let lower_id = id.to_lowercase();
    let version = normalized_nuspec_version;
    let file = format!("{lower_id}.{version}.nupkg");

    Ok(Ok(NugetPublishPlan {
        id: id.clone(),
        lower_id: lower_id.clone(),
        version,
        file: file.clone(),
        bytes,
        metadata: PublishedMetadata {
            file: file.clone(),
            display_id: id.clone(),
            listed: true,
            semver2: is_semver2_nuget_version(&nuspec.version),
            dependency_groups: nuspec.dependency_groups,
            nuspec_xml,
        },
    }))
}

// ---- nuget-registration.ts ----------------------------------------------------

fn registration_leaf_url(base: &str, lower: &str, version: &str) -> String {
    format!("{base}/v3/registrations/{lower}/{version}.json")
}

fn package_content_url(base: &str, lower: &str, version: &str) -> String {
    format!("{base}/v3-flatcontainer/{lower}/{version}/{lower}.{version}.nupkg")
}

/// `buildNugetRegistrationItem`.
pub fn build_nuget_registration_item(
    id: &str,
    version: &str,
    metadata: &NugetVersionMeta,
    base: &str,
) -> Value {
    let lower = id.to_lowercase();
    let display_id = metadata.display_id.clone().unwrap_or_else(|| id.to_string());
    let leaf = registration_leaf_url(base, &lower, version);
    let content = package_content_url(base, &lower, version);
    let dependency_groups: Vec<Value> = metadata
        .dependency_groups
        .clone()
        .unwrap_or_default()
        .iter()
        .map(|group| {
            let deps: Vec<Value> = group
                .dependencies
                .iter()
                .map(|dep| {
                    json!({
                        "id": dep.id,
                        "range": dep.range,
                        "registration": format!("{}/v3/registrations/{}/index.json", base, dep.id.to_lowercase()),
                    })
                })
                .collect();
            let mut mapped = Map::new();
            if let Some(tfm) = &group.target_framework {
                mapped.insert("targetFramework".to_string(), json!(tfm));
            }
            mapped.insert("dependencies".to_string(), Value::Array(deps));
            Value::Object(mapped)
        })
        .collect();

    json!({
        "@id": leaf,
        "@type": "Package",
        "catalogEntry": {
            "@id": leaf,
            "@type": "PackageDetails",
            "id": display_id,
            "version": version,
            "listed": metadata.listed != Some(false),
            "packageContent": content,
            "dependencyGroups": dependency_groups,
        },
        "packageContent": content,
        "registrationLeafUrl": leaf,
        "registration": format!("{base}/v3/registrations/{lower}/index.json"),
    })
}

/// `buildNugetRegistrationIndex`: one page holding every version, ordered as
/// given (callers sort ascending by normalized version).
pub fn build_nuget_registration_index(
    id: &str,
    base: &str,
    versions: &[(String, NugetVersionMeta)],
) -> Value {
    let lower = id.to_lowercase();
    let registration_url = format!("{base}/v3/registrations/{lower}/index.json");
    let items: Vec<Value> = versions
        .iter()
        .map(|(version, meta)| build_nuget_registration_item(id, version, meta, base))
        .collect();
    let pages: Vec<Value> = if versions.is_empty() {
        Vec::new()
    } else {
        vec![json!({
            "@id": registration_url,
            "count": items.len(),
            "lower": versions[0].0,
            "upper": versions[versions.len() - 1].0,
            "items": items,
        })]
    };
    json!({ "count": pages.len(), "items": pages })
}

// ---- nuget-search.ts ----------------------------------------------------------

/// Parsed `/v3/query` search parameters (`NugetSearchQuery`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NugetSearchQuery {
    pub q: String,
    pub skip: i64,
    pub take: i64,
    pub include_prerelease: bool,
    pub include_semver2: bool,
}

/// `parseNugetSearchQuery` (`NugetSearchQuerySchema` + transform).
pub fn parse_nuget_search_query(query: Option<&str>) -> Result<NugetSearchQuery, RegistryError> {
    const MESSAGE: &str = "invalid search query";
    let pairs = query_pairs(query);
    let q = query_param(&pairs, "q").unwrap_or("").trim().to_lowercase();
    let skip = bounded_search_integer(query_param(&pairs, "skip"), 0, 0, None);
    let take = bounded_search_integer(query_param(&pairs, "take"), 20, 1, Some(100));
    if skip < 0 || take < 1 {
        return Err(input_error(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            MESSAGE,
            "take",
            MESSAGE,
        ));
    }
    let include_prerelease =
        query_param(&pairs, "prerelease").unwrap_or("").to_lowercase() == "true";
    let include_semver2 = query_param(&pairs, "semVerLevel") == Some("2.0.0");
    Ok(NugetSearchQuery { q, skip, take, include_prerelease, include_semver2 })
}

/// A live version row with successfully parsed metadata (`StoredVersionRow`).
pub type StoredNugetRow = (VersionRow, NugetVersionMeta);

/// `storedVersionRows` for NuGet metadata: drop unparsable rows, drop
/// delisted rows unless `include_unlisted`, sort ascending by normalized
/// version (stable).
pub fn stored_nuget_rows(rows: Vec<VersionRow>, include_unlisted: bool) -> Vec<StoredNugetRow> {
    let mut parsed: Vec<StoredNugetRow> = rows
        .into_iter()
        .filter_map(|row| {
            let meta = parse_nuget_version_meta(&row.metadata)?;
            (include_unlisted || meta.listed != Some(false)).then_some((row, meta))
        })
        .collect();
    parsed.sort_by(|a, b| compare_nuget_versions(&a.0.version, &b.0.version));
    parsed
}

/// `filterNugetSearchVersions`: prerelease / SemVer-2 gates.
pub fn filter_nuget_search_versions(
    versions: &[StoredNugetRow],
    query: &NugetSearchQuery,
) -> Vec<StoredNugetRow> {
    versions
        .iter()
        .filter(|(row, meta)| {
            if !query.include_prerelease && is_prerelease_nuget_version(&row.version) {
                return false;
            }
            if !query.include_semver2
                && (meta.semver2.unwrap_or(false) || is_semver2_nuget_version(&row.version))
            {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

/// `buildNugetSearchResult` for one package's filtered version list.
pub fn build_nuget_search_result(
    package_name: &str,
    versions: &[StoredNugetRow],
    base: &str,
) -> Value {
    let Some((latest_row, latest_meta)) = versions.last() else {
        // TS throws; callers guarantee non-empty input, so this degrades to an
        // inert entry instead of panicking a handler.
        return Value::Null;
    };
    let lower = package_name.to_lowercase();
    let version_entries: Vec<Value> = versions
        .iter()
        .map(|(row, _)| {
            json!({
                "version": row.version,
                "downloads": 0,
                "@id": format!("{base}/v3/registrations/{lower}/{}.json", row.version),
            })
        })
        .collect();
    json!({
        "id": latest_meta.display_id.clone().unwrap_or_else(|| package_name.to_string()),
        "version": latest_row.version,
        "versions": version_entries,
        "packageTypes": [],
        "registration": format!("{base}/v3/registrations/{lower}/index.json"),
        "totalDownloads": 0,
    })
}

/// `nugetSearchWindow` (virtual-merge window bounds).
fn nuget_search_window(query: Option<&str>) -> (i64, i64) {
    let pairs = query_pairs(query);
    let skip = bounded_search_integer(query_param(&pairs, "skip"), 0, 0, Some(10_000));
    let take = bounded_search_integer(query_param(&pairs, "take"), 20, 0, Some(100));
    (skip, take)
}

/// `allNugetSearchResultsRequest`: reset the paging window to page zero at the
/// member page size so each member returns everything it has.
fn all_nuget_search_results_request(req: &RegistryRequest) -> RegistryRequest {
    const MEMBER_SIZE: i64 = 100;
    let mut pairs = query_pairs(req.uri().query());
    pairs.retain(|(k, _)| k != "skip" && k != "take");
    pairs.push(("skip".to_string(), "0".to_string()));
    pairs.push(("take".to_string(), MEMBER_SIZE.to_string()));
    let query = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode_query_component(k), encode_query_component(v)))
        .collect::<Vec<_>>()
        .join("&");
    let uri = http::Uri::builder()
        .path_and_query(format!("{}?{}", req.uri().path(), query))
        .build()
        .unwrap_or_else(|_| req.uri().clone());
    let mut out = http::Request::builder()
        .method(req.method().clone())
        .uri(uri)
        .version(req.version())
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| {
            http::Request::builder()
                .method(req.method().clone())
                .uri(req.uri().clone())
                .body(axum::body::Body::empty())
                .unwrap_or_default()
        });
    *out.headers_mut() = req.headers().clone();
    out
}

/// One member search page reduced for merging (`NugetSearchBody`).
struct NugetSearchBody {
    data: Vec<Value>,
}

/// `parseNugetSearchBody`: rewrite member mount paths into the virtual mount,
/// then accept only bodies whose `data` is an array (totalHits stays
/// optional).
fn parse_nuget_search_body(
    text: &str,
    member_mount_path: &str,
    virtual_mount_path: &str,
) -> Option<NugetSearchBody> {
    let rewritten = if member_mount_path == virtual_mount_path {
        text.to_string()
    } else {
        text.replace(&format!("/{member_mount_path}/"), &format!("/{virtual_mount_path}/"))
    };
    let body: Value = serde_json::from_str(&rewritten).ok()?;
    let data = body.get("data")?.as_array()?.clone();
    if body.get("totalHits").is_some_and(|total| !total.is_number()) {
        return None;
    }
    Some(NugetSearchBody { data })
}

/// `mergeNugetSearchBodies`: drop unidentifiable items, dedupe across members
/// by lowercase `id`, keep member order, slice the requested window; total
/// counts pre-slice.
fn merge_nuget_search_bodies(bodies: Vec<Option<NugetSearchBody>>, window: (i64, i64)) -> Value {
    let (skip, take) = window;
    let mut seen: Vec<String> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    for body in bodies.into_iter().flatten() {
        for item in body.data {
            let Some(key) = item.get("id").and_then(Value::as_str).map(str::to_lowercase) else {
                continue;
            };
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            items.push(item);
        }
    }
    let total = items.len();
    let sliced: Vec<Value> =
        items.into_iter().skip(skip.max(0) as usize).take(take.max(0) as usize).collect();
    json!({ "totalHits": total, "data": sliced })
}

// ---- nuget-publish-lifecycle.ts -----------------------------------------------

/// Blob-ref kind for the immutable `.nupkg` (`generic_file` in TS).
const NUGET_BLOB_KIND: &str = "generic_file";

/// Handle `PUT /v3/package` (`handleNugetPublish`): parse, store immutably,
/// commit the version; conflicts answer 409 with no body.
async fn handle_nuget_publish(mut req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
    let parsed = match parse_nuget_publish_request(&mut req).await {
        Ok(Ok(plan)) => plan,
        Ok(Err(err)) => return json_status(err.status, json!({ "error": err.error })),
        Err(err) => return registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    };

    let size_bytes = parsed.bytes.len() as i64;
    let scope = parsed.file.clone();

    let conflict_ctx = ctx.clone();
    let conflict_version = parsed.version.clone();
    let meta_plan = parsed.metadata.clone();
    let scan_lower = parsed.lower_id.clone();
    let scan_version = parsed.version.clone();
    let asset_lower = parsed.lower_id.clone();
    let asset_version = parsed.version.clone();
    let asset_scope = scope.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: parsed.lower_id.clone(), namespace: None },
        version: parsed.version.clone(),
        blob: StoreBlobWithRefInput {
            data: parsed.bytes.clone(),
            media_type: Some("application/octet-stream".to_string()),
            kind: NUGET_BLOB_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: NUGET_BLOB_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |_stored: &registry::StoredBlob| {
            metadata_to_json(&meta_plan.clone().into_stored(_stored.digest.clone()))
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(scan_lower),
            version: Some(scan_version),
            media_type: Some("application/octet-stream".to_string()),
        },
        asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: "nuget_package".to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(asset_scope.clone()),
                media_type: Some("application/octet-stream".to_string()),
                size_bytes: None,
                metadata: Some(json!({ "id": asset_lower, "version": asset_version })),
            })
        })),
        // NuGet packages are immutable. A retention tombstone still reserves
        // the normalized package version, so old bytes cannot be replaced by
        // re-push (versions.find includes soft-deleted rows).
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(async move {
                ctx.data.find_version(&handle, &version).await.ok().flatten().is_some()
            })
        })),
    };

    match publish_immutable_version_blob_response(
        ctx,
        input,
        success_response(),
        conflict_response(),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

fn success_response() -> PublishHook<registry::PublishSuccess> {
    Some(Arc::new(|_success: &registry::PublishSuccess| {
        Box::pin(async move { empty_body_response(StatusCode::CREATED) })
            as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    }))
}

fn conflict_response() -> PublishHook<PackageRow> {
    Some(Arc::new(|_pkg: &PackageRow| {
        Box::pin(async move { empty_body_response(StatusCode::CONFLICT) })
            as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    }))
}

// ---- adapter (port of nuget-adapter.ts) ---------------------------------------

const NUGET_SEARCH_PACKAGE_BATCH_SIZE: i64 = 250;
const NUGET_REGISTRATION_CACHE_LIMIT: usize = 256;

/// A cached registration document plus the change probe it was built from
/// (`NugetRegistrationCacheBody`).
#[derive(Clone)]
struct RegistrationCacheEntry {
    fingerprint: String,
    text: String,
}

/// Bounded cache standing in for TS `repoResponseCache`
/// (`BoundedLruCache`, `maxEntries: 256`), scoped per repo: true LRU — reads
/// and overwrites refresh recency, and insertion evicts the least-recently
/// used entry once the cap is reached.
#[derive(Default)]
struct RegistrationCache {
    inner: Mutex<(HashMap<String, RegistrationCacheEntry>, VecDeque<String>)>,
}

impl RegistrationCache {
    fn get(&self, key: &str) -> Option<RegistrationCacheEntry> {
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.0.get(key).cloned()?;
        // `BoundedLruCache.get` refreshes recency.
        guard.1.retain(|k| k != key);
        guard.1.push_back(key.to_string());
        Some(entry)
    }

    fn set(&self, key: String, entry: RegistrationCacheEntry) {
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // `BoundedLruCache.set`: a re-inserted key refreshes recency, then the
        // least-recently used entries are evicted before the insert.
        if guard.0.remove(&key).is_some() {
            guard.1.retain(|k| k != &key);
        }
        while guard.1.len() >= NUGET_REGISTRATION_CACHE_LIMIT {
            match guard.1.pop_front() {
                Some(oldest) => {
                    guard.0.remove(&oldest);
                }
                None => break,
            }
        }
        guard.1.push_back(key.clone());
        guard.0.insert(key, entry);
    }

    /// Invalidate every entry belonging to one repository (`clear(ctx)`).
    fn clear_repo(&self, repo_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = format!("{repo_id}\0");
        guard.0.retain(|key, _| !key.starts_with(&prefix));
        guard.1.retain(|key| !key.starts_with(&prefix));
    }
}

/// The NuGet registry plugin (`NugetAdapter` / `nugetRegistryPlugin`).
pub struct NugetAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
    registration_cache: RegistrationCache,
}

impl std::fmt::Debug for NugetAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NugetAdapter").field("descriptor", &self.descriptor).finish_non_exhaustive()
    }
}

impl Default for NugetAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl NugetAdapter {
    pub fn new() -> Self {
        // `permissions(p.byParams([artifactRule(file…), packageRule(id…)]))`.
        let package_rule = package_rule(PackageRuleOptions {
            param: "id",
            base: PackageParamOptions {
                normalize: Some(Arc::new(|id: &str, _input| Some(id.to_lowercase()))),
                ..Default::default()
            },
        });
        let artifact_rule = artifact_rule(ArtifactRuleOptions {
            param: "file",
            base: registry::ArtifactParamOptions {
                normalize: Some(Arc::new(|file: &str, input: &registry::PermissionInput| {
                    (input.param("id").is_some() && input.param("version").is_some())
                        .then(|| file.to_string())
                })),
                package_name: Some(Arc::new(|input: &registry::PermissionInput| {
                    input.param("id").map(str::to_lowercase)
                })),
                artifact_ref: Some(Arc::new(|_file: &str, input: &registry::PermissionInput| {
                    canonical_nuget_artifact_ref(input.param("id"), input.param("version"))
                })),
                ..Default::default()
            },
        });
        let resolver = by_params(vec![artifact_rule, package_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "nuget",
                display_name: "NuGet",
                mount_segment: "nuget",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &["x-nuget-apikey"],
                error_response_kind: ErrorResponseKind::SingleError,
                // TS declares compressible *handler ids* (serviceIndex/search/
                // versions/registration/registrationLeaf); the Rust descriptor
                // seam carries content types only, so nothing maps 1:1.
                compressible_content_types: &[],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
            registration_cache: RegistrationCache::default(),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::with_flags(
                Method::GET,
                "/v3/index.json",
                "serviceIndex",
                RouteFlags { service_index: true, ..RouteFlags::none() },
            ),
            RouteEntry::with_flags(
                Method::GET,
                "/v3/query",
                "search",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            RouteEntry::new(Method::PUT, "/v3/package", "publish"),
            RouteEntry::new(Method::DELETE, "/v3/package/:id/:version", "delete"),
            RouteEntry::new(Method::POST, "/v3/package/:id/:version", "relist"),
            RouteEntry::new(Method::GET, "/v3-flatcontainer/:id/index.json", "versions"),
            RouteEntry::new(Method::GET, "/v3-flatcontainer/:id/:version/:file", "download"),
            RouteEntry::new(Method::GET, "/v3/registrations/:id/index.json", "registration"),
            RouteEntry::new(Method::GET, "/v3/registrations/:id/:file", "registrationLeaf"),
        ]
    }

    fn base(&self, ctx: &RequestCtx) -> String {
        format!("{}/{}", ctx.base_url, ctx.repo.mount_path)
    }

    /// `requireRegistryPackage`: resolve by name or 404.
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

    /// Live versions only; sorted by SemVer so flat-container +
    /// registration bounds are correct (`listVersions`).
    async fn list_versions(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageHandle,
        include_unlisted: bool,
    ) -> Result<Vec<StoredNugetRow>, RegistryError> {
        let rows = ctx.data.list_live_versions(pkg, ListVersionsOpts::default()).await?;
        Ok(stored_nuget_rows(rows, include_unlisted))
    }

    async fn service_index(&self, headers: &http::HeaderMap, ctx: &RequestCtx) -> RegistryResponse {
        let base = self.base(ctx);
        json_response_with_etag(
            headers,
            &json!({
                "version": "3.0.0",
                "resources": [
                    { "@id": format!("{base}/v3-flatcontainer/"), "@type": "PackageBaseAddress/3.0.0" },
                    { "@id": format!("{base}/v3/package"), "@type": "PackagePublish/2.0.0" },
                    { "@id": format!("{base}/v3/registrations/"), "@type": "RegistrationsBaseUrl/3.6.0" },
                    { "@id": format!("{base}/v3/query"), "@type": "SearchQueryService/3.5.0" },
                ],
            }),
        )
    }

    async fn versions(
        &self,
        id: &str,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, &id.to_lowercase()).await?;
        let rows = ctx
            .data
            .list_live_versions(&PackageHandle::from(&pkg), ListVersionsOpts::default())
            .await?;
        let mut versions: Vec<String> = rows.into_iter().map(|row| row.version).collect();
        versions.sort_by(|a, b| compare_nuget_versions(a, b));
        if versions.is_empty() {
            return Err(Errors::not_found(None));
        }
        Ok(json_response_with_etag(headers, &json!({ "versions": versions })))
    }

    fn registration_fingerprint(fingerprints: &[registry::VersionFingerprint]) -> String {
        fingerprints
            .iter()
            .map(|row| format!("{}\0{}", row.version, row.updated_at.timestamp_millis()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    async fn build_registration_entry(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageHandle,
        id: &str,
        base: &str,
        fingerprint: &str,
    ) -> Result<RegistrationCacheEntry, RegistryError> {
        let versions = self.list_versions(ctx, pkg, true).await?;
        let pairs: Vec<(String, NugetVersionMeta)> =
            versions.into_iter().map(|(row, meta)| (row.version, meta)).collect();
        let index = build_nuget_registration_index(id, base, &pairs);
        Ok(RegistrationCacheEntry {
            fingerprint: fingerprint.to_string(),
            text: serde_json::to_string(&index).unwrap_or_else(|_| "{}".to_string()),
        })
    }

    async fn registration(
        &self,
        id: &str,
        headers: &http::HeaderMap,
        base: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, &id.to_lowercase()).await?;
        let cache_key = format!("{}\0{}\0{}", ctx.repo.id, pkg.id, base);
        let fingerprints = ctx.data.list_live_fingerprints(&PackageHandle::from(&pkg)).await?;
        let fingerprint = Self::registration_fingerprint(&fingerprints);
        let cached = match self.registration_cache.get(&cache_key) {
            Some(entry) if entry.fingerprint == fingerprint => entry,
            _ => {
                let entry = self
                    .build_registration_entry(
                        ctx,
                        &PackageHandle::from(&pkg),
                        id,
                        base,
                        &fingerprint,
                    )
                    .await?;
                self.registration_cache.set(cache_key, entry.clone());
                entry
            }
        };
        // `textEtag(text)` equals this helper's default body hash.
        Ok(text_response_with_etag(
            headers,
            &cached.text,
            &[("content-type", "application/json; charset=utf-8")],
        ))
    }

    async fn registration_leaf(
        &self,
        id: &str,
        file: &str,
        headers: &http::HeaderMap,
        base: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if !file.to_lowercase().ends_with(".json") {
            return Err(Errors::not_found(None));
        }
        let raw_version = &file[..file.len() - ".json".len()];
        let version = parse_nuget_version_input(raw_version)?;
        let norm = normalize_nuget_version(&version).ok_or_else(|| Errors::not_found(None))?;
        let pkg = self.require_package(ctx, &id.to_lowercase()).await?;
        let row = ctx
            .data
            .find_live_version(&PackageHandle::from(&pkg), &norm)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let metadata =
            parse_nuget_version_meta(&row.metadata).ok_or_else(|| Errors::not_found(None))?;
        Ok(json_response_with_etag(
            headers,
            &build_nuget_registration_item(id, &row.version, &metadata, base),
        ))
    }

    async fn search(
        &self,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let headers = req.headers().clone();
        let query = parse_nuget_search_query(req.uri().query())?;
        let base = self.base(ctx);
        let mut data: Vec<Value> = Vec::new();
        let (mut total_hits, mut offset, mut total_packages) = (0i64, 0i64, 0i64);
        let _ = total_packages;
        loop {
            let page = ctx
                .data
                .search_packages(&ctx.repo.id, &query.q, offset, NUGET_SEARCH_PACKAGE_BATCH_SIZE)
                .await?;
            total_packages = page.total;
            offset += page.packages.len() as i64;
            if page.packages.is_empty() {
                break;
            }
            let versions_by_package_id =
                ctx.data.list_live_versions_for_packages(&page.packages, false).await?;
            for pkg in &page.packages {
                let rows = versions_by_package_id.get(&pkg.id).cloned().unwrap_or_default();
                let versions =
                    filter_nuget_search_versions(&stored_nuget_rows(rows, false), &query);
                if versions.is_empty() {
                    continue;
                }
                if total_hits >= query.skip && (data.len() as i64) < query.take {
                    data.push(build_nuget_search_result(&pkg.name, &versions, &base));
                }
                total_hits += 1;
            }
            if offset >= total_packages {
                break;
            }
        }
        Ok(json_response_with_etag(&headers, &json!({ "totalHits": total_hits, "data": data })))
    }

    async fn download(
        &self,
        id: &str,
        version: &str,
        file: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let lower = id.to_lowercase();
        let pkg = self.require_package(ctx, &lower).await?;
        let Some(norm) = normalize_nuget_version(version) else {
            return Err(Errors::not_found(None));
        };
        // The filename segment must match the canonical `{id}.{version}.nupkg`
        // (or `.nuspec`) this server builds.
        let is_nuspec = file.to_lowercase().ends_with(".nuspec");
        let expected = format!("{lower}.{norm}.{}", if is_nuspec { "nuspec" } else { "nupkg" });
        if !file.is_empty() && file.to_lowercase() != expected {
            return Err(Errors::not_found(None));
        }
        if is_nuspec {
            let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), &norm).await?;
            let metadata = row.as_ref().and_then(|r| parse_nuget_version_meta(&r.metadata));
            let Some(metadata) = metadata else { return Err(Errors::not_found(None)) };
            let xml = metadata.nuspec_xml.clone().unwrap_or_else(|| {
                format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\"><metadata><id>{}</id><version>{}</version></metadata></package>\n",
                    escape_xml(id),
                    escape_xml(&norm),
                )
            });
            let mut res = http::Response::new(axum::body::Body::from(xml));
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            return Ok(res);
        }
        let scope = format!("{lower}.{norm}.nupkg");
        serve_version_blob::<NugetVersionMeta>(
            ctx,
            ServeVersionBlobOptions {
                name: lower,
                version: norm,
                digest: Arc::new(
                    |_pkg: &PackageRow, _row: &VersionRow, metadata: &NugetVersionMeta| {
                        Some(metadata.nupkg_digest.clone())
                    },
                ),
                parse_metadata: Some(Arc::new(|value: Value| parse_nuget_version_meta(&value))),
                content_type: registry::BlobSelector::Value("application/octet-stream".to_string()),
                download_filename: None,
                common: ServeBlobCommonOptions {
                    kind: NUGET_BLOB_KIND.to_string(),
                    scope,
                    ..ServeBlobCommonOptions::default()
                },
            },
        )
        .await
    }

    async fn set_listed(
        &self,
        id: &str,
        version: &str,
        listed: bool,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, &id.to_lowercase()).await?;
        let Some(norm) = normalize_nuget_version(version) else {
            return Err(Errors::not_found(None));
        };
        let row = ctx
            .data
            .find_live_version(&PackageHandle::from(&pkg), &norm)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let metadata =
            parse_nuget_version_meta(&row.metadata).ok_or_else(|| Errors::not_found(None))?;
        let mut merged = match metadata_to_json(&metadata) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        merged.insert("listed".to_string(), json!(listed));
        ctx.data.update_version_metadata(&row.id, Value::Object(merged), None).await?;
        self.registration_cache.clear_repo(&ctx.repo.id);
        Ok(empty_body_response(if listed { StatusCode::OK } else { StatusCode::NO_CONTENT }))
    }

    async fn handle_virtual_search(&self, input: VirtualSearchInput) -> RegistryResponse {
        let window = nuget_search_window(input.req.uri().query());
        let member_request = all_nuget_search_results_request(&input.req);
        let virtual_mount = input.ctx.repo.mount_path.clone();
        // One collector call fans out to every authorized member.
        let bodies = (input.collect_member_responses)(member_request, input.ctx.repo.clone()).await;
        let mut parsed: Vec<Option<NugetSearchBody>> = Vec::with_capacity(bodies.len());
        for member in bodies {
            if !member.response.status().is_success() {
                parsed.push(None);
                continue;
            }
            let member_mount = member.member.mount_path.clone();
            parsed.push(
                response_text(member.response)
                    .await
                    .and_then(|text| parse_nuget_search_body(&text, &member_mount, &virtual_mount)),
            );
        }
        json_response_with_etag(input.req.headers(), &merge_nuget_search_bodies(parsed, window))
    }
}

/// `canonicalNugetArtifactRef`: the flat-container filename for `(id, version)`
/// when both normalize, else `None`.
fn canonical_nuget_artifact_ref(id: Option<&str>, version: Option<&str>) -> Option<String> {
    let id = id?;
    let version = version?;
    let normalized = normalize_nuget_version(version)?;
    Some(format!("{}.{normalized}.nupkg", id.to_lowercase()))
}

#[async_trait::async_trait]
impl RegistryPlugin for NugetAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &self.descriptor
    }

    fn routes(&self) -> Vec<RouteEntry> {
        Self::routes()
    }

    fn required_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schema validation runs BEFORE permission resolution
        // (validateRouteParams in TS raises before the permission resolver).
        if let Some(id) = m.param("id") {
            parse_nuget_id(id, |message| {
                input_error(
                    StatusCode::BAD_REQUEST,
                    RegistryErrorCode::NameInvalid,
                    "invalid package id",
                    "id",
                    message,
                )
            })?;
        }
        if m.param("version").is_some() {
            parse_nuget_version_input(m.param("version").unwrap_or_default())?;
        }
        if m.entry.handler_id == "download"
            && let Some(file) = m.param("file")
        {
            parse_nuget_file(file, "invalid package filename")?;
        }
        Ok((self.permission)(method, m))
    }

    fn auth_challenge(
        &self,
        _perm: &Permission,
        _ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        // TS `.basicAuth()`: plain Basic challenge on 401/403.
        Some(registry::basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let params = |key: &str| m.param(key).map(str::to_string);
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "serviceIndex" => Ok(self.service_index(req.headers(), &ctx).await),
            "search" => self.search(req, &ctx).await,
            "publish" => Ok(handle_nuget_publish(req, &ctx).await),
            "delete" => {
                self.set_listed(
                    &params("id").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    false,
                    &ctx,
                )
                .await
            }
            "relist" => {
                self.set_listed(
                    &params("id").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    true,
                    &ctx,
                )
                .await
            }
            "versions" => {
                self.versions(&params("id").unwrap_or_default(), req.headers(), &ctx).await
            }
            "download" => {
                self.download(
                    &params("id").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    &params("file").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "registration" => {
                let base = self.base(&ctx);
                self.registration(&params("id").unwrap_or_default(), req.headers(), &base, &ctx)
                    .await
            }
            "registrationLeaf" => {
                let base = self.base(&ctx);
                self.registration_leaf(
                    &params("id").unwrap_or_default(),
                    &params("file").unwrap_or_default(),
                    req.headers(),
                    &base,
                    &ctx,
                )
                .await
            }
            other => Err(RegistryError::new(
                StatusCode::NOT_IMPLEMENTED,
                RegistryErrorCode::Unsupported,
                format!("registry route handler is not registered: {other}"),
            )),
        };
        match result {
            Ok(response) => response,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    async fn virtual_search(&self, input: VirtualSearchInput) -> Option<RegistryResponse> {
        Some(self.handle_virtual_search(input).await)
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("NuGet"),
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| {
                // `nugetDependencyGraph`: flatten dependencyGroups → id→range.
                let mut deps: Vec<(String, String)> = Vec::new();
                if let Some(groups) =
                    input.metadata.get("dependencyGroups").and_then(Value::as_array)
                {
                    for group in groups {
                        if let Some(list) = group.get("dependencies").and_then(Value::as_array) {
                            for dep in list {
                                if let (Some(id), Some(range)) = (
                                    dep.get("id").and_then(Value::as_str),
                                    dep.get("range").and_then(Value::as_str),
                                ) {
                                    deps.push((id.to_string(), range.to_string()));
                                }
                            }
                        }
                    }
                }
                DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("NuGet"),
                    purl_type: Some("nuget"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("nupkgDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }
}

// ---- tests (pure cases from the *.test.ts files) -------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
    use super::*;
    use registry::compile_routes;

    fn zip_with_nuspec(xml: &str, deflated: bool) -> Vec<u8> {
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let options = if deflated {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)
            } else {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
            };
            writer.start_file("package.nuspec", options).expect("zip entry");
            writer.write_all(xml.as_bytes()).expect("zip write");
            writer.finish().expect("zip finish");
        }
        buf.into_inner()
    }

    #[test]
    fn normalizes_versions() {
        assert_eq!(normalize_nuget_version("1.2.3"), Some("1.2.3".into()));
        assert_eq!(normalize_nuget_version(" 1.02 "), Some("1.2.0".into()));
        assert_eq!(normalize_nuget_version("1.2.3.0"), Some("1.2.3".into()));
        assert_eq!(normalize_nuget_version("1.2.3-BETA.1"), Some("1.2.3-beta.1".into()));
        assert_eq!(normalize_nuget_version("1.2.3+build.5"), Some("1.2.3".into()));
        assert_eq!(normalize_nuget_version("1.2-beta"), Some("1.2.0-beta".into()));
        assert_eq!(normalize_nuget_version("1.2.3.4"), Some("1.2.3.4".into()));
        assert_eq!(normalize_nuget_version(""), None);
        assert_eq!(normalize_nuget_version("abc"), None);
        assert_eq!(normalize_nuget_version("1.2.3.4.5"), None);
        assert_eq!(normalize_nuget_version("1.2.3-"), None);
        assert_eq!(normalize_nuget_version("1.2.3-bad!"), None);
    }

    #[test]
    fn compares_normalized_versions() {
        assert_eq!(compare_nuget_versions("1.2.3", "1.2.3"), std::cmp::Ordering::Equal);
        assert_eq!(compare_nuget_versions("1.2.3", "1.10.0"), std::cmp::Ordering::Less);
        assert_eq!(compare_nuget_versions("1.2", "1.2.0"), std::cmp::Ordering::Equal);
        assert_eq!(compare_nuget_versions("1.2.3", "1.2.3-alpha"), std::cmp::Ordering::Greater);
        assert_eq!(compare_nuget_versions("1.2.3-alpha", "1.2.3-beta"), std::cmp::Ordering::Less);
        assert_eq!(
            compare_nuget_versions("1.2.3-alpha.1", "1.2.3-alpha.2"),
            std::cmp::Ordering::Less
        );
        assert_eq!(compare_nuget_versions("1.2.3-alpha", "1.2.3-1"), std::cmp::Ordering::Greater);
        assert_eq!(compare_nuget_versions("1.0.0", "1.0.0.1"), std::cmp::Ordering::Less);
    }

    #[test]
    fn detects_prerelease_and_semver2() {
        assert!(is_prerelease_nuget_version("1.0.0-beta"));
        assert!(!is_prerelease_nuget_version("1.0.0"));
        assert!(is_semver2_nuget_version("1.0.0+b7"));
        assert!(is_semver2_nuget_version("1.0.0-rc.1"));
        assert!(!is_semver2_nuget_version("1.0.0-beta"));
        assert!(!is_semver2_nuget_version("1.0.0"));
    }

    #[test]
    fn escapes_xml() {
        assert_eq!(escape_xml("a<b>&\"c\""), "a&lt;b&gt;&amp;&quot;c&quot;");
    }

    #[test]
    fn extracts_root_nuspec_stored_and_deflated() {
        let xml = "<package><metadata><id>Demo</id><version>1.2.3</version></metadata></package>";
        for deflated in [true, false] {
            let bytes = zip_with_nuspec(xml, deflated);
            assert_eq!(extract_nuspec_xml(&bytes).as_deref(), Some(xml), "deflated={deflated}");
            let meta = extract_nuspec_meta(&bytes).expect("meta");
            assert_eq!(meta.id, "Demo");
            assert_eq!(meta.version, "1.2.3");
            assert!(meta.dependency_groups.is_empty());
        }
    }

    #[test]
    fn ignores_nested_nuspec_and_garbage() {
        assert_eq!(extract_nuspec_xml(b"not a zip"), None);
        assert_eq!(extract_nuspec_xml(b""), None);
        assert!(!is_root_nuspec_name("tools/sub.nuspec"));
        assert!(is_root_nuspec_name("PACKAGE.NUSPEC"));
        assert!(!is_root_nuspec_name(".nuspec"));
    }

    #[test]
    fn parses_dependency_groups_from_zip() {
        let xml = concat!(
            "<package><metadata>",
            "<id>Demo</id><version>1.0.0</version>",
            "<dependencies>",
            "<dependency id=\"A\" version=\"[1.0,2.0)\" include=\"all\" />",
            "<group targetFramework=\"net6.0\">",
            "<dependency id=\"B\" version=\"&gt;= 2.0\" />",
            "</group>",
            "</dependencies>",
            "</metadata></package>"
        );
        let meta = extract_nuspec_meta(&zip_with_nuspec(xml, true)).expect("meta");
        assert_eq!(meta.dependency_groups.len(), 2);
        // Direct dependencies come first as a group-less bucket.
        assert_eq!(meta.dependency_groups[0].target_framework, None);
        assert_eq!(
            meta.dependency_groups[0].dependencies,
            vec![NuspecDependency {
                id: "A".into(),
                range: "[1.0,2.0)".into(),
                include: Some("all".into()),
                exclude: None,
            }]
        );
        assert_eq!(meta.dependency_groups[1].target_framework.as_deref(), Some("net6.0"));
        assert_eq!(meta.dependency_groups[1].dependencies[0].range, ">= 2.0");
    }

    #[test]
    fn rejects_metadata_over_dependency_cap() {
        let deps: String =
            (0..600).map(|i| format!("<dependency id=\"D{i}\" version=\"1.0\" />")).collect();
        let xml = format!("<dependencies>{deps}</dependencies>");
        assert!(parse_dependencies(&xml).is_none());
    }

    #[test]
    fn parses_stored_metadata_strictly() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let meta = NugetVersionMeta {
            nupkg_digest: digest.clone(),
            file: "demo.1.0.0.nupkg".into(),
            display_id: Some("Demo".into()),
            listed: Some(true),
            semver2: Some(false),
            dependency_groups: None,
            nuspec_xml: None,
        };
        let value = metadata_to_json(&meta);
        assert_eq!(parse_nuget_version_meta(&value), Some(meta));
        // Unknown keys rejected (strictObject).
        let mut extra = value.clone();
        extra.as_object_mut().unwrap().insert("surprise".into(), json!(1));
        assert_eq!(parse_nuget_version_meta(&extra), None);
        // Bad digest shape rejected.
        let mut bad = value;
        bad.as_object_mut().unwrap().insert("nupkgDigest".into(), json!("deadbeef"));
        assert_eq!(parse_nuget_version_meta(&bad), None);
    }

    #[test]
    fn builds_registration_documents() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let meta = NugetVersionMeta {
            nupkg_digest: digest,
            file: "demo.1.0.0.nupkg".into(),
            display_id: Some("Demo".into()),
            listed: Some(true),
            semver2: Some(false),
            dependency_groups: Some(vec![NuspecDependencyGroup {
                target_framework: None,
                dependencies: vec![NuspecDependency {
                    id: "Other".into(),
                    range: "[1.0,)".into(),
                    include: None,
                    exclude: None,
                }],
            }]),
            nuspec_xml: None,
        };
        let item =
            build_nuget_registration_item("Demo", "1.0.0", &meta, "https://reg.example/repo");
        let catalog = &item["catalogEntry"];
        assert_eq!(catalog["id"], "Demo");
        assert_eq!(catalog["listed"], true);
        assert_eq!(
            item["packageContent"],
            "https://reg.example/repo/v3-flatcontainer/demo/1.0.0/demo.1.0.0.nupkg"
        );
        assert_eq!(
            catalog["dependencyGroups"][0]["dependencies"][0]["registration"],
            "https://reg.example/repo/v3/registrations/other/index.json"
        );

        let index = build_nuget_registration_index(
            "Demo",
            "https://reg.example/repo",
            &[("1.0.0".into(), meta.clone()), ("1.1.0".into(), meta)],
        );
        assert_eq!(index["count"], 1);
        let page = &index["items"][0];
        assert_eq!(page["count"], 2);
        assert_eq!(page["lower"], "1.0.0");
        assert_eq!(page["upper"], "1.1.0");

        let empty = build_nuget_registration_index("X", "b", &[]);
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["items"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn parses_search_query() {
        let query = parse_nuget_search_query(Some(
            "q=NuGet+Core&skip=4&take=200&prerelease=true&semVerLevel=2.0.0",
        ))
        .expect("query");
        assert_eq!(query.q, "nuget core");
        assert_eq!(query.skip, 4);
        assert_eq!(query.take, 100); // max clamp
        assert!(query.include_prerelease);
        assert!(query.include_semver2);

        let defaults = parse_nuget_search_query(None).expect("defaults");
        assert_eq!(defaults.q, "");
        assert_eq!(defaults.skip, 0);
        assert_eq!(defaults.take, 20);
        assert!(!defaults.include_prerelease);

        // take below the floor falls back to 20.
        let floored = parse_nuget_search_query(Some("take=-3")).expect("floored");
        assert_eq!(floored.take, 20);
    }

    fn sample_row(version: &str, semver2: bool) -> StoredNugetRow {
        (
            VersionRow {
                id: format!("row-{version}"),
                org_id: "org".into(),
                package_id: "pkg".into(),
                version: version.to_string(),
                metadata: Value::Null,
                size_bytes: 0,
                published_by_user_id: None,
                published_by_token_id: None,
                deleted_at: None,
                created_at: chrono::DateTime::UNIX_EPOCH,
                updated_at: chrono::DateTime::UNIX_EPOCH,
            },
            NugetVersionMeta {
                nupkg_digest: format!("sha256:{}", "c".repeat(64)),
                file: format!("demo.{version}.nupkg"),
                display_id: None,
                listed: Some(true),
                semver2: Some(semver2),
                dependency_groups: None,
                nuspec_xml: None,
            },
        )
    }

    #[test]
    fn filters_search_versions() {
        let query = NugetSearchQuery {
            q: String::new(),
            skip: 0,
            take: 20,
            include_prerelease: false,
            include_semver2: false,
        };
        let rows = vec![
            sample_row("1.0.0", false),
            sample_row("1.1.0-beta", false),
            sample_row("2.0.0", true),
        ];
        let filtered = filter_nuget_search_versions(&rows, &query);
        assert_eq!(filtered.iter().map(|(r, _)| r.version.clone()).collect::<Vec<_>>(), ["1.0.0"]);

        let everything =
            NugetSearchQuery { include_prerelease: true, include_semver2: true, ..query };
        assert_eq!(filter_nuget_search_versions(&rows, &everything).len(), 3);
    }

    #[test]
    fn merges_virtual_search_bodies() {
        let mk = |mount: &str, id: &str| {
            json!({ "totalHits": 5, "data": [{ "id": id, "@id": format!("/{mount}/v3/query") }] })
                .to_string()
        };
        let first = parse_nuget_search_body(&mk("alpha", "Demo"), "alpha", "virt").expect("first");
        let second = parse_nuget_search_body(&mk("beta", "demo"), "beta", "virt").expect("second");
        let none = parse_nuget_search_body("not json", "beta", "virt");
        assert!(none.is_none());

        let merged = merge_nuget_search_bodies(vec![Some(first), Some(second)], (0, 20));
        assert_eq!(merged["totalHits"], 1); // dedupe by lowercase id
        assert_eq!(merged["data"][0]["@id"], "/virt/v3/query"); // mount rewritten

        let items: Vec<Value> = (0..5).map(|i| json!({ "id": format!("p{i}") })).collect();
        let body = NugetSearchBody { data: items };
        let sliced = merge_nuget_search_bodies(vec![Some(body)], (2, 2));
        assert_eq!(sliced["totalHits"], 5);
        let ids: Vec<&str> =
            sliced["data"].as_array().unwrap().iter().filter_map(|v| v["id"].as_str()).collect();
        assert_eq!(ids, ["p2", "p3"]);
    }

    #[test]
    fn resets_member_search_window() {
        let req = http::Request::builder()
            .uri("/v3/query?q=x&skip=9&take=7")
            .body(axum::body::Body::empty())
            .unwrap();
        let member = all_nuget_search_results_request(&req);
        let query = member.uri().query().unwrap_or("");
        assert!(query.contains("skip=0"));
        assert!(query.contains("take=100"));
        assert!(query.contains("q="));
    }

    #[test]
    fn canonical_artifact_ref_normalizes() {
        assert_eq!(
            canonical_nuget_artifact_ref(Some("Demo.Core"), Some("1.2.3.0")),
            Some("demo.core.1.2.3.nupkg".to_string())
        );
        assert_eq!(canonical_nuget_artifact_ref(Some("x"), None), None);
        assert_eq!(canonical_nuget_artifact_ref(Some("x"), Some("!")), None);
    }

    #[test]
    fn multipart_file_extraction() {
        let boundary = "bn";
        let ct = format!("multipart/form-data; boundary={boundary}");
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\ncontent-disposition: form-data; name=\"meta\"\r\n\r\njunk\r\n--{boundary}\r\ncontent-disposition: form-data; name=\"file\"; filename=\"demo.1.0.nupkg\"\r\ncontent-type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(b"PK\x03\x04payload");
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        // TS nuget uses the default `anyContentDispositionPart` predicate: the
        // FIRST content-disposition part wins, even a leading text field.
        assert_eq!(extract_multipart_file(&ct, &body).as_deref(), Some(b"junk".as_slice()));
        assert_eq!(extract_multipart_file("text/plain", &body), None);
    }

    #[test]
    fn route_table_shape() {
        let routes = NugetAdapter::routes();
        assert_eq!(routes.len(), 9);
        assert_eq!(routes[0].pattern, "/v3/index.json");
        assert!(routes[0].flags.service_index);
        assert!(routes[1].flags.searchable);
        assert_eq!(routes[2].method, Method::PUT);
        assert_eq!(routes[2].handler_id, "publish");
        assert_eq!(routes[5].pattern, "/v3-flatcontainer/:id/index.json");
    }

    #[test]
    fn descriptor_shape() {
        let adapter = NugetAdapter::new();
        let d = adapter.descriptor();
        assert_eq!(d.id, "nuget");
        assert_eq!(d.display_name, "NuGet");
        assert_eq!(d.mount_segment, "nuget");
        assert!(d.capabilities.virtualizable);
        assert!(!d.capabilities.proxyable);
        assert_eq!(d.api_key_headers, ["x-nuget-apikey"]);
        assert_eq!(d.error_response_kind, ErrorResponseKind::SingleError);
    }

    fn route_match(handler: &str, path: &str, params: &[(&str, &str)]) -> RouteMatch {
        let routes = compile_routes(NugetAdapter::routes());
        let entry = routes
            .iter()
            .find(|r| r.entry.handler_id == handler)
            .unwrap_or_else(|| panic!("route {handler}"))
            .clone();
        RouteMatch {
            entry: entry.entry,
            params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            path: path.to_string(),
        }
    }

    #[test]
    fn required_permission_scopes_and_validates() {
        // `required_permission` ignores its ctx; exercise the resolver and
        // the pre-permission param validation directly.
        let adapter = NugetAdapter::new();

        // Download resolves an artifact-scoped permission via the file rule.
        let input = registry::PermissionInput::from_match(
            &Method::GET,
            &route_match(
                "download",
                "/x",
                &[("id", "Demo"), ("version", "1.0.0"), ("file", "demo.1.0.0.nupkg")],
            ),
        );
        let perm = (adapter.permission)(
            &Method::GET,
            &route_match(
                "download",
                "/x",
                &[("id", "Demo"), ("version", "1.0.0"), ("file", "demo.1.0.0.nupkg")],
            ),
        );
        let _ = input;
        assert!(matches!(perm.action, types::Action::Read));
        assert!(perm.resource.is_some());

        // Publish requires write.
        let publish_perm = (adapter.permission)(
            &Method::PUT,
            &route_match("publish", "/x", &[("id", "demo"), ("version", "1.0.0")]),
        );
        assert!(matches!(publish_perm.action, types::Action::Write));

        // Param validation runs before permission resolution.
        let bad_version = parse_nuget_version_input("!!").err().expect("reject bad version");
        assert_eq!(bad_version.status, StatusCode::NOT_FOUND);
        assert_eq!(bad_version.code, RegistryErrorCode::ManifestUnknown);

        let bad_file =
            parse_nuget_file("../evil", "invalid package filename").err().expect("reject bad file");
        assert_eq!(bad_file.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_file.code, RegistryErrorCode::NameInvalid);

        let bad_id = parse_nuget_id("../evil", |m| {
            input_error(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid package id",
                "id",
                m,
            )
        })
        .err()
        .expect("reject bad id");
        assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn bounded_integer_windows() {
        assert_eq!(bounded_search_integer(None, 7, 0, None), 7);
        assert_eq!(bounded_search_integer(Some("nope"), 7, 0, None), 7);
        assert_eq!(bounded_search_integer(Some("-5"), 7, 0, None), 7);
        assert_eq!(bounded_search_integer(Some("3.9"), 7, 0, None), 3);
        assert_eq!(bounded_search_integer(Some("999"), 7, 0, Some(100)), 100);
    }

    #[test]
    fn registration_cache_evicts_and_clears_per_repo() {
        let cache = RegistrationCache::default();
        for i in 0..(NUGET_REGISTRATION_CACHE_LIMIT + 10) {
            cache.set(
                format!("r{i}\0k"),
                RegistrationCacheEntry { fingerprint: "f".into(), text: "t".into() },
            );
        }
        let guard = cache.inner.lock().unwrap();
        assert_eq!(guard.0.len(), NUGET_REGISTRATION_CACHE_LIMIT);
        drop(guard);
        cache.set(
            "other\0k".to_string(),
            RegistrationCacheEntry { fingerprint: "f".into(), text: "t".into() },
        );
        cache.clear_repo("other");
        assert!(cache.get("other\0k").is_none());
        // The oldest keys were evicted once the cap was exceeded (r260 is among
        // the newest and survives).
        assert!(cache.get("r0\0k").is_none());
        assert!(cache.get(&format!("r{}\0k", NUGET_REGISTRATION_CACHE_LIMIT + 9)).is_some());
    }
}
