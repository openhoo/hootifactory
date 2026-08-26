//! Chocolatey (NuGet OData v2 / Atom feed) — port of
//! `packages/registry-chocolatey/src` (`chocolatey-adapter.ts`,
//! `chocolatey-validation.ts`, `chocolatey-feed.ts`, `chocolatey-nuspec.ts`,
//! `chocolatey-multipart.ts`, `chocolatey-publish.ts`,
//! `chocolatey-publish-lifecycle.ts`, `chocolatey-search.ts`).
//!
//! Reads return Atom feeds/entries (the NuGet v2 protocol the `choco` CLI
//! speaks); push accepts a `.nupkg` — multipart or raw — and derives id/version
//! from the embedded root nuspec. Virtualizable, not proxyable.
//!
//! Deviations from TS (documented):
//! - The push body buffers through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` instead of streaming; status codes and error
//!   bodies are unchanged.

use std::io::Read as _;
use std::sync::{Arc, LazyLock};

use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::read::DeflateDecoder;
use hooti_core::digest::is_valid_digest;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, StatusCode};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest as ShaDigest, Sha512};

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    ErrorResponseKind, ListVersionsOpts, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageParamOptions, PackageRow, PackageRuleOptions, Permission, PermissionInput,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteFlags, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_rule, basic_auth_challenge,
    blocked_by_scan_policy, by_params, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, response_with_etag, serve_registry_blob, text_etag,
};

const ATOM_FEED_CONTENT_TYPE: &str = "application/atom+xml;type=feed;charset=utf-8";
const ATOM_ENTRY_CONTENT_TYPE: &str = "application/atom+xml;type=entry;charset=utf-8";
const XML_CONTENT_TYPE: &str = "application/xml; charset=utf-8";
/// Blob-ref kind for stored `.nupkg` files (TS uses the shared generic kind).
pub const CHOCOLATEY_FILE_KIND: &str = "generic_file";
const NUPKG_MEDIA_TYPE: &str = "application/zip";

const SEARCH_PACKAGE_PAGE_SIZE: i64 = 100;
const MAX_SEARCH_SCANNED_PACKAGES: i64 = 1_000;

// ---- validation (chocolatey-validation.ts) ----------------------------------

fn is_valid_package_id(id: &str) -> bool {
    let mut chars = id.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `ChocolateyIdSchema`: trim + 1..=128 + `[A-Za-z0-9][A-Za-z0-9_.-]*`.
pub fn validate_chocolatey_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if (1..=128).contains(&trimmed.len()) && is_valid_package_id(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn is_valid_prerelease(prerelease: &str) -> bool {
    prerelease.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// NuGet/Chocolatey version normalization: numeric core (3-4 segments), drop a
/// trailing zero 4th segment and build metadata, lowercase the prerelease tag.
pub fn normalize_chocolatey_version(version: &str) -> Option<String> {
    let mut normalized = version.trim();
    if normalized.is_empty() {
        return None;
    }
    if let Some(at) = normalized.find('+') {
        normalized = &normalized[..at];
    }
    let (core_raw, prerelease_raw) = match normalized.find('-') {
        Some(at) => (&normalized[..at], Some(&normalized[at + 1..])),
        None => (normalized, None),
    };
    if core_raw.is_empty() && prerelease_raw.is_some() {
        // "-beta" alone has no core segments.
        return None;
    }
    let prerelease = match prerelease_raw {
        Some("") => return None,
        Some(p) if !is_valid_prerelease(p) => return None,
        Some(p) => Some(p.to_lowercase()),
        None => None,
    };
    let parts: Vec<&str> = core_raw.split('.').collect();
    if parts.len() < 2
        || parts.len() > 4
        || !parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let mut numbers: Vec<String> =
        parts.iter().map(|p| p.parse::<u64>().unwrap_or(0).to_string()).collect();
    while numbers.len() < 3 {
        numbers.push("0".to_string());
    }
    if numbers.len() == 4 && numbers[3] == "0" {
        numbers.pop();
    }
    Some(match prerelease {
        Some(pre) => format!("{}-{}", numbers.join("."), pre),
        None => numbers.join("."),
    })
}

/// `ChocolateyVersionInputSchema`: trim + normalize check.
pub fn validate_chocolatey_version_input(version: &str) -> Option<String> {
    let trimmed = version.trim();
    if (1..=256).contains(&trimmed.len()) { normalize_chocolatey_version(trimmed) } else { None }
}

pub fn is_prerelease_chocolatey_version(version: &str) -> bool {
    version.contains('-')
}

/// Render a canonical timezone-less OData `Edm.DateTime`
/// (`2026-01-02T03:04:05`, no fractional seconds, no trailing `Z`).
pub fn to_edm_datetime(date: &DateTime<Utc>) -> String {
    date.format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Compare two normalized versions ascending; a release outranks its prerelease.
pub fn compare_chocolatey_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let pa = split_version(a);
    let pb = split_version(b);
    for i in 0..pa.core.len().max(pb.core.len()) {
        let diff = pa.core.get(i).copied().unwrap_or(0) as i64
            - pb.core.get(i).copied().unwrap_or(0) as i64;
        if diff != 0 {
            return diff.cmp(&0);
        }
    }
    match (&pa.prerelease, &pb.prerelease) {
        (None, Some(_)) => Greater,
        (Some(_), None) => Less,
        (Some(x), Some(y)) => compare_prerelease(x, y),
        (None, None) => Equal,
    }
}

struct SplitVersion {
    core: Vec<u64>,
    prerelease: Option<String>,
}

fn split_version(version: &str) -> SplitVersion {
    let (core_part, prerelease) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre.to_string())),
        None => (version, None),
    };
    SplitVersion {
        core: core_part.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect(),
        prerelease,
    }
}

fn is_numeric_identifier(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    for i in 0..aa.len().max(bb.len()) {
        let x = match aa.get(i) {
            Some(x) => *x,
            None => return Less,
        };
        let y = match bb.get(i) {
            Some(y) => *y,
            None => return Greater,
        };
        let x_number = is_numeric_identifier(x);
        let y_number = is_numeric_identifier(y);
        if x_number && y_number {
            let xn = x.parse::<u64>().unwrap_or(0);
            let yn = y.parse::<u64>().unwrap_or(0);
            if xn != yn {
                return xn.cmp(&yn);
            }
        } else if x_number != y_number {
            return if x_number { Less } else { Greater };
        } else if x != y {
            return x.cmp(y);
        }
    }
    Equal
}

/// Escape text for inclusion in XML element/attribute content (`escapeXml`).
pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Parse the `Id='X',Version='Y'` OData key segment used by
/// `Packages(Id='X',Version='Y')`; `None` when it cannot be decomposed.
pub fn parse_odata_key(segment: &str) -> Option<(String, String)> {
    let open = segment.find('(').map(|at| at as isize).unwrap_or(-1);
    let mut inner = segment;
    if open >= 0 {
        let close = if segment.ends_with(')') { segment.len() - 1 } else { segment.len() };
        inner = &segment[(open + 1) as usize..close];
    }
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    let mut values: Vec<(String, String)> = Vec::new();
    let at = |i: usize| chars.get(i).copied();

    while i < chars.len() {
        while matches!(at(i), Some(' ') | Some(',')) {
            i += 1;
        }
        let key_start = i;
        while matches!(at(i), Some(c) if c.is_ascii_alphabetic()) {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect::<String>().to_lowercase();
        while at(i) == Some(' ') {
            i += 1;
        }
        if key.is_empty() || at(i) != Some('=') {
            return None;
        }
        i += 1;
        while at(i) == Some(' ') {
            i += 1;
        }
        if at(i) != Some('\'') {
            return None;
        }
        i += 1;
        let mut value = String::new();
        loop {
            match at(i) {
                None => break,
                Some('\'') => {
                    if at(i + 1) == Some('\'') {
                        value.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                Some(c) => {
                    value.push(c);
                    i += 1;
                }
            }
        }
        values.push((key, value));
        while at(i) == Some(' ') {
            i += 1;
        }
        if i < chars.len() && at(i) != Some(',') {
            return None;
        }
    }
    let id = values.iter().find(|(k, _)| k == "id")?.1.clone();
    let version = values.iter().find(|(k, _)| k == "version")?.1.clone();
    Some((id, version))
}

/// Strip surrounding single quotes from an OData query-string literal
/// (unescaping doubled quotes).
pub fn unquote_odata_literal(value: Option<&str>) -> String {
    let Some(value) = value else { return String::new() };
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        trimmed.to_string()
    }
}

/// One nuspec-declared dependency.
#[derive(Clone, Debug, PartialEq)]
pub struct ChocolateyDependency {
    pub id: String,
    pub range: String,
}

/// What we persist per pushed `.nupkg` (`ChocolateyVersionMetaSchema`,
/// strictObject: unknown keys reject).
#[derive(Clone, Debug, PartialEq)]
pub struct ChocolateyVersionMeta {
    pub nupkg_digest: String,
    pub package_hash: String,
    pub package_hash_algorithm: &'static str,
    pub size: i64,
    pub id: String,
    pub version: String,
    pub title: Option<String>,
    pub authors: Option<String>,
    pub description: Option<String>,
    pub tags: Option<String>,
    pub dependencies: Option<Vec<ChocolateyDependency>>,
    pub listed: Option<bool>,
}

impl ChocolateyVersionMeta {
    /// camelCase JSON form as persisted.
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("nupkgDigest".into(), Value::String(self.nupkg_digest.clone()));
        obj.insert("packageHash".into(), Value::String(self.package_hash.clone()));
        obj.insert(
            "packageHashAlgorithm".into(),
            Value::String(self.package_hash_algorithm.to_string()),
        );
        obj.insert("size".into(), json!(self.size));
        obj.insert("id".into(), Value::String(self.id.clone()));
        obj.insert("version".into(), Value::String(self.version.clone()));
        for (key, value) in [
            ("title", &self.title),
            ("authors", &self.authors),
            ("description", &self.description),
            ("tags", &self.tags),
        ] {
            if let Some(v) = value {
                obj.insert(key.into(), Value::String(v.clone()));
            }
        }
        if let Some(deps) = &self.dependencies {
            obj.insert(
                "dependencies".into(),
                Value::Array(
                    deps.iter().map(|d| json!({ "id": d.id, "range": d.range })).collect(),
                ),
            );
        }
        if let Some(listed) = self.listed {
            obj.insert("listed".into(), json!(listed));
        }
        Value::Object(obj)
    }
}

const META_KEYS: &[&str] = &[
    "nupkgDigest",
    "packageHash",
    "packageHashAlgorithm",
    "size",
    "id",
    "version",
    "title",
    "authors",
    "description",
    "tags",
    "dependencies",
    "listed",
];

fn opt_bounded(value: &Value, key: &str, max: usize) -> Option<Option<String>> {
    match value.get(key) {
        None => Some(None),
        Some(Value::String(s)) if s.len() <= max => Some(Some(s.clone())),
        Some(_) => None,
    }
}

/// Validate one dependency entry (`ChocolateyDependencySchema`). Reserved OData
/// delimiters in ranges are rejected so a crafted range can never forge extra
/// `id:range:tfm` entries in `<d:Dependencies>`.
fn validate_dependency(dep: &ChocolateyDependency) -> bool {
    validate_chocolatey_id(&dep.id).is_some()
        && dep.range.len() <= 512
        && !dep.range.contains(':')
        && !dep.range.contains('|')
}

/// Parse persisted per-version metadata; `None` on any shape violation
/// including unknown keys (strictObject).
pub fn parse_chocolatey_version_meta(value: &Value) -> Option<ChocolateyVersionMeta> {
    let obj = value.as_object()?;
    if obj.keys().any(|key| !META_KEYS.contains(&key.as_str())) {
        return None;
    }
    let nupkg_digest = obj.get("nupkgDigest")?.as_str()?;
    if !is_valid_digest(nupkg_digest) {
        return None;
    }
    let package_hash = obj.get("packageHash")?.as_str()?;
    if package_hash.is_empty() || package_hash.len() > 256 {
        return None;
    }
    let algorithm = match obj.get("packageHashAlgorithm")?.as_str()? {
        "SHA512" => "SHA512",
        "SHA256" => "SHA256",
        _ => return None,
    };
    let size = obj.get("size")?.as_i64()?;
    if size < 0 {
        return None;
    }
    let id = validate_chocolatey_id(obj.get("id")?.as_str()?)?;
    let version = obj.get("version")?.as_str()?;
    if version.is_empty() || version.len() > 256 {
        return None;
    }
    let dependencies = match obj.get("dependencies") {
        None => None,
        Some(Value::Array(items)) => {
            if items.len() > 512 {
                return None;
            }
            let mut deps = Vec::with_capacity(items.len());
            for item in items {
                deps.push(ChocolateyDependency {
                    id: validate_chocolatey_id(item.get("id")?.as_str()?)?,
                    range: {
                        let range = item.get("range")?.as_str()?;
                        if !validate_dependency(&ChocolateyDependency {
                            id: "a".to_string(),
                            range: range.to_string(),
                        }) {
                            return None;
                        }
                        range.to_string()
                    },
                });
            }
            Some(deps)
        }
        Some(_) => return None,
    };
    let listed = match obj.get("listed") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return None,
    };
    Some(ChocolateyVersionMeta {
        nupkg_digest: nupkg_digest.to_string(),
        package_hash: package_hash.to_string(),
        package_hash_algorithm: algorithm,
        size,
        id,
        version: version.to_string(),
        title: opt_bounded(value, "title", 1024)?,
        authors: opt_bounded(value, "authors", 4096)?,
        description: opt_bounded(value, "description", 16_384)?,
        tags: opt_bounded(value, "tags", 4096)?,
        dependencies,
        listed,
    })
}

// ---- feed rendering (chocolatey-feed.ts) -------------------------------------

const ATOM_NS: &str = "http://www.w3.org/2005/Atom";
const DS_NS: &str = "http://schemas.microsoft.com/ado/2007/08/dataservices";
const M_NS: &str = "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata";
const APP_NS: &str = "http://www.w3.org/2007/app";
const SCHEME: &str = "http://schemas.microsoft.com/ado/2007/08/dataservices/scheme";

/// AtomPub service document advertising the `Packages` collection.
pub fn build_service_document(base: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n\
         <service xml:base=\"{xml_base}\" xmlns=\"{APP_NS}\" xmlns:atom=\"{ATOM_NS}\">\
         <workspace><atom:title>Default</atom:title>\
         <collection href=\"Packages\"><atom:title>Packages</atom:title></collection>\
         </workspace></service>\n",
        xml_base = escape_xml(&format!("{base}/")),
    )
}

/// A fixed EDMX document describing the V2FeedPackage entity type.
pub fn build_metadata_document() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n\
         <edmx:Edmx Version=\"1.0\" xmlns:edmx=\"http://schemas.microsoft.com/ado/2007/06/edmx\">\
         <edmx:DataServices xmlns:m=\"{M_NS}\" m:DataServiceVersion=\"2.0\">\
         <Schema Namespace=\"NuGet.Server.DataServices\" xmlns=\"http://schemas.microsoft.com/ado/2006/04/edm\">\
         <EntityType Name=\"V2FeedPackage\" m:HasStream=\"true\">\
         <Key><PropertyRef Name=\"Id\"/><PropertyRef Name=\"Version\"/></Key>\
         <Property Name=\"Id\" Type=\"Edm.String\" Nullable=\"false\"/>\
         <Property Name=\"Version\" Type=\"Edm.String\" Nullable=\"false\"/>\
         <Property Name=\"Title\" Type=\"Edm.String\"/>\
         <Property Name=\"Authors\" Type=\"Edm.String\"/>\
         <Property Name=\"Description\" Type=\"Edm.String\"/>\
         <Property Name=\"Tags\" Type=\"Edm.String\"/>\
         <Property Name=\"IsLatestVersion\" Type=\"Edm.Boolean\" Nullable=\"false\"/>\
         <Property Name=\"IsAbsoluteLatestVersion\" Type=\"Edm.Boolean\" Nullable=\"false\"/>\
         <Property Name=\"IsPrerelease\" Type=\"Edm.Boolean\" Nullable=\"false\"/>\
         <Property Name=\"PackageHash\" Type=\"Edm.String\"/>\
         <Property Name=\"PackageHashAlgorithm\" Type=\"Edm.String\"/>\
         <Property Name=\"PackageSize\" Type=\"Edm.Int64\" Nullable=\"false\"/>\
         <Property Name=\"Published\" Type=\"Edm.DateTime\" Nullable=\"false\"/>\
         <Property Name=\"Dependencies\" Type=\"Edm.String\"/>\
         </EntityType>\
         <EntityContainer Name=\"FeedContext\" m:IsDefaultEntityContainer=\"true\">\
         <EntitySet Name=\"Packages\" EntityType=\"NuGet.Server.DataServices.V2FeedPackage\"/>\
         </EntityContainer>\
         </Schema></edmx:DataServices></edmx:Edmx>\n"
    )
}

/// OData encodes a dependency set as `id:range:tfm` entries joined by `|`.
pub fn encode_dependencies(metadata: &ChocolateyVersionMeta) -> String {
    metadata
        .dependencies
        .as_ref()
        .map(|deps| {
            deps.iter()
                .map(|dep| format!("{}:{}:", dep.id, dep.range))
                .collect::<Vec<_>>()
                .join("|")
        })
        .unwrap_or_default()
}

fn property(name: &str, value: &str, r#type: Option<&str>, nullable_empty: bool) -> String {
    if value.is_empty() && nullable_empty {
        return format!("<d:{name} m:null=\"true\"/>");
    }
    let type_attr = r#type.map(|t| format!(" m:type=\"{t}\"")).unwrap_or_default();
    format!("<d:{name}{type_attr}>{}</d:{name}>", escape_xml(value))
}

/// Render a single V2FeedPackage `<entry>` (without the feed wrapper).
pub fn build_entry(
    base: &str,
    meta: &ChocolateyVersionMeta,
    is_latest: bool,
    is_absolute_latest: bool,
    published: &str,
) -> String {
    let download_url = format!(
        "{}/api/v2/package/{}/{}",
        base,
        urlencode(&meta.id.to_lowercase()),
        urlencode(&meta.version)
    );
    let entry_id = format!(
        "{}/api/v2/Packages(Id='{}',Version='{}')",
        base,
        escape_xml(&meta.id),
        escape_xml(&meta.version)
    );
    let mut out = String::from("<entry>");
    out.push_str("<id>");
    out.push_str(&escape_xml(&entry_id));
    out.push_str("</id>");
    out.push_str("<title type=\"text\">");
    out.push_str(&escape_xml(&meta.id));
    out.push_str("</title>");
    out.push_str("<content type=\"application/zip\" src=\"");
    out.push_str(&escape_xml(&download_url));
    out.push_str("\"/>");
    out.push_str("<category term=\"NuGet.Server.DataServices.V2FeedPackage\" scheme=\"");
    out.push_str(SCHEME);
    out.push_str("\"/>");
    out.push_str("<m:properties>");
    out.push_str(&property("Id", &meta.id, None, false));
    out.push_str(&property("Version", &meta.version, None, false));
    out.push_str(&property("Title", meta.title.as_deref().unwrap_or(&meta.id), None, false));
    // Authors/Description/Tags are optional in the nuspec; NuGet emits
    // m:null="true" for an absent value rather than an empty element.
    out.push_str(&property("Authors", meta.authors.as_deref().unwrap_or(""), None, true));
    out.push_str(&property("Description", meta.description.as_deref().unwrap_or(""), None, true));
    out.push_str(&property("Tags", meta.tags.as_deref().unwrap_or(""), None, true));
    out.push_str(&property("IsLatestVersion", &is_latest.to_string(), Some("Edm.Boolean"), false));
    out.push_str(&property(
        "IsAbsoluteLatestVersion",
        &is_absolute_latest.to_string(),
        Some("Edm.Boolean"),
        false,
    ));
    out.push_str(&property(
        "IsPrerelease",
        &is_prerelease_chocolatey_version(&meta.version).to_string(),
        Some("Edm.Boolean"),
        false,
    ));
    out.push_str(&property("PackageHash", &meta.package_hash, None, false));
    out.push_str(&property("PackageHashAlgorithm", meta.package_hash_algorithm, None, false));
    out.push_str(&property("PackageSize", &meta.size.to_string(), Some("Edm.Int64"), false));
    out.push_str(&property("Published", published, Some("Edm.DateTime"), false));
    out.push_str(&property("Dependencies", &encode_dependencies(meta), None, false));
    out.push_str("</m:properties></entry>");
    out
}

/// Wrap zero or more rendered entries into an Atom `<feed>`.
pub fn build_feed(base: &str, entries: &[String]) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n\
         <feed xml:base=\"{}\" xmlns=\"{ATOM_NS}\" xmlns:d=\"{DS_NS}\" xmlns:m=\"{M_NS}\">\
         <title type=\"text\">Packages</title>\
         <id>{}</id>{}\
         </feed>\n",
        escape_xml(&format!("{base}/api/v2/")),
        escape_xml(&format!("{base}/api/v2/Packages")),
        entries.concat(),
    )
}

/// Wrap a single rendered entry into a standalone Atom entry document.
pub fn build_entry_document(entry: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n{}\n",
        rereplace_entry_open_tag(entry),
    )
}

/// `entry.replace("<entry>", "<entry xmlns=... ...>")` (first occurrence only).
fn rereplace_entry_open_tag(entry: &str) -> String {
    let namespaced = format!("<entry xmlns=\"{ATOM_NS}\" xmlns:d=\"{DS_NS}\" xmlns:m=\"{M_NS}\">");
    match entry.find("<entry>") {
        Some(at) => format!("{}{}{}", &entry[..at], namespaced, &entry[at + "<entry>".len()..]),
        None => entry.to_string(),
    }
}

/// `encodeURIComponent` equivalent for path segments.
fn urlencode(segment: &str) -> String {
    const SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'*')
        .remove(b'!')
        .remove(b'~')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')');
    percent_encoding::utf8_percent_encode(segment, SET).to_string()
}

// ---- nuspec extraction (chocolatey-nuspec.ts) --------------------------------

const MAX_NUSPEC_TAG_CHARS: usize = 16 * 1024;
const MAX_NUSPEC_DEPENDENCIES: usize = 512;
const MAX_NUSPEC_BYTES: usize = 1024 * 1024;

fn u16_le(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([*buf.get(at).unwrap_or(&0), *buf.get(at + 1).unwrap_or(&0)])
}

fn u32_le(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([
        *buf.get(at).unwrap_or(&0),
        *buf.get(at + 1).unwrap_or(&0),
        *buf.get(at + 2).unwrap_or(&0),
        *buf.get(at + 3).unwrap_or(&0),
    ])
}

/// Inflate raw-DEFLATE data with the exact expected output size and cap.
fn inflate_nuspec_data(data: &[u8], method: u16, expected: u32) -> Option<Vec<u8>> {
    if expected as usize > MAX_NUSPEC_BYTES {
        return None;
    }
    match method {
        0 => {
            if data.len() != expected as usize {
                return None;
            }
            Some(data.to_vec())
        }
        8 => {
            let mut decoder = DeflateDecoder::new(data);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).ok()?;
            if out.len() != expected as usize {
                return None;
            }
            Some(out)
        }
        _ => None,
    }
}

/// Walk the central directory of a zip to locate and inflate the single
/// root-level `*.nuspec` entry (`readNuspecXml`).
fn read_nuspec_xml(zip: &[u8]) -> Option<String> {
    let min = zip.len().saturating_sub(22 + 0xffff);
    let mut eocd = None;
    let scan_start = zip.len().checked_sub(22)?;
    let mut i = scan_start;
    loop {
        if u32_le(zip, i) == 0x06054b50 {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;
    let count = u16_le(zip, eocd + 10);
    let mut p = u32_le(zip, eocd + 16) as usize;
    for _ in 0..count {
        if u32_le(zip, p) != 0x02014b50 {
            break;
        }
        let method = u16_le(zip, p + 10);
        let comp_size = u32_le(zip, p + 20);
        let uncomp_size = u32_le(zip, p + 24);
        let name_len = u16_le(zip, p + 28) as usize;
        let extra_len = u16_le(zip, p + 30) as usize;
        let comment_len = u16_le(zip, p + 32) as usize;
        let local_off = u32_le(zip, p + 42) as usize;
        if p + 46 + name_len + extra_len + comment_len > zip.len() {
            return None;
        }
        let name = std::str::from_utf8(zip.get(p + 46..p + 46 + name_len)?).ok()?;
        p += 46 + name_len + extra_len + comment_len;
        // Root-level *.nuspec entries only.
        let is_root_nuspec = !name.contains('/')
            && name.len() > ".nuspec".len()
            && name[name.len() - ".nuspec".len()..].eq_ignore_ascii_case(".nuspec");
        if !is_root_nuspec {
            continue;
        }
        if comp_size as usize > MAX_NUSPEC_BYTES || uncomp_size as usize > MAX_NUSPEC_BYTES {
            return None;
        }
        if u32_le(zip, local_off) != 0x04034b50 {
            return None;
        }
        let data_start = local_off
            + 30
            + u16_le(zip, local_off + 26) as usize
            + u16_le(zip, local_off + 28) as usize;
        let data_end = data_start.checked_add(comp_size as usize)?;
        if data_end > zip.len() {
            return None;
        }
        let data = &zip[data_start..data_end];
        let raw = inflate_nuspec_data(data, method, uncomp_size)?;
        return String::from_utf8(raw).ok();
    }
    None
}

/// Nuspec metadata extracted from a `.nupkg` (`NuspecMeta`).
#[derive(Clone, Debug, PartialEq)]
pub struct NuspecMeta {
    pub id: String,
    pub version: String,
    pub title: Option<String>,
    pub authors: Option<String>,
    pub description: Option<String>,
    pub tags: Option<String>,
    pub dependencies: Vec<NuspecDependency>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NuspecDependency {
    pub id: String,
    pub range: String,
}

fn decode_xml_entity(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn is_xml_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn is_attr_name_start(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_lowercase() || c == '_' || c == ':'
}

fn is_attr_name_char(c: char) -> bool {
    is_attr_name_start(c) || c.is_ascii_digit() || c == '.' || c == '-'
}

/// Collect `name="value"` attributes of an XML tag body (`attrMap`).
fn attr_map(tag: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = tag.chars().collect();
    let mut attrs = Vec::new();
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
        let quote = match chars.get(cursor) {
            Some(q @ ('"' | '\'')) => *q,
            _ => {
                cursor += 1;
                continue;
            }
        };
        cursor += 1;
        let value_start = cursor;
        let value_end = match chars[value_start..].iter().position(|c| *c == quote) {
            Some(off) => value_start + off,
            None => break,
        };
        let value: String = chars[value_start..value_end].iter().collect();
        attrs.push((name, decode_xml_entity(&value)));
        cursor = value_end + 1;
    }
    attrs
}

fn dependency_from_tag(tag: &str) -> Option<NuspecDependency> {
    let mut id = None;
    let mut range = None;
    for (key, value) in attr_map(tag) {
        match key.as_str() {
            "id" => id = Some(value.trim().to_string()),
            "version" => range = Some(value.trim().to_string()),
            _ => {}
        }
    }
    let id = id.filter(|v| !v.is_empty())?;
    Some(NuspecDependency { id, range: range.unwrap_or_default() })
}

struct ScannedTag<'a> {
    name: String,
    source: &'a str,
    closing: bool,
}

/// Scan XML tags (`scanXmlTags`): name + raw source for each non-comment tag
/// within the per-tag char cap.
fn scan_xml_tags(xml: &str) -> Vec<ScannedTag<'_>> {
    let mut tags = Vec::new();
    let mut cursor = 0usize;
    while let Some(start_rel) = xml[cursor..].find('<') {
        let start = cursor + start_rel;
        let end = match xml[start + 1..].find('>') {
            Some(rel) => start + 1 + rel,
            None => break,
        };
        cursor = end + 1;
        if end - start + 1 > MAX_NUSPEC_TAG_CHARS {
            continue;
        }
        let body = xml[start + 1..end].trim();
        if body.is_empty() || body.starts_with('!') || body.starts_with('?') {
            continue;
        }
        let closing = body.starts_with('/');
        let tag_body = if closing { body[1..].trim_start() } else { body };
        let name_end = tag_body.find(|c: char| c.is_whitespace() || c == '/' || c == '>');
        let name = match name_end {
            Some(at) => &tag_body[..at],
            None => tag_body,
        };
        if name.is_empty() {
            continue;
        }
        tags.push(ScannedTag { name: name.to_lowercase(), source: &xml[start..=end], closing });
    }
    tags
}

/// Flatten `<dependency>` entries under `<dependencies>` (`parseDependencies`);
/// `None` when more than the dependency cap appears (malformed/crafted).
fn parse_dependencies(xml: &str) -> Option<Vec<NuspecDependency>> {
    let mut in_dependencies = false;
    let mut dependencies = Vec::new();
    let mut processed_dependency_tags = 0usize;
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
        if !tag.closing && tag.name == "dependency" {
            processed_dependency_tags += 1;
            if processed_dependency_tags > MAX_NUSPEC_DEPENDENCIES {
                return None;
            }
            if let Some(dep) = dependency_from_tag(tag.source) {
                dependencies.push(dep);
            }
        }
    }
    Some(dependencies)
}

static ID_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"(?i)<id>\s*([^<]+?)\s*</id>"));
static VERSION_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"(?i)<version>\s*([^<]+?)\s*</version>"));

fn read_simple_tag(xml: &str, tag: &str) -> Option<String> {
    simple_tag_match(xml, tag)
}

fn simple_tag_match(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let open_at = find_ci(xml, &open)?;
    let after = &xml[open_at + open.len()..];
    let close_at = find_ci(after, &close)?;
    let inner = after[..close_at].trim();
    (!inner.is_empty()).then(|| decode_xml_entity(inner))
}

/// Case-insensitive substring search returning an offset into `haystack`
/// itself. Never searches a case-transformed copy: `str::to_lowercase` can
/// change byte lengths for non-ASCII input (e.g. `İ`), which would shift every
/// subsequent offset and panic on char boundaries in publisher-controlled
/// nuspec content. Tag names are ASCII, so ASCII-case-insensitive byte
/// comparison is exactly the TS `(?i)` behavior here.
fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let (hay, ned) = (haystack.as_bytes(), needle.as_bytes());
    if ned.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - ned.len()).find(|&i| hay[i..i + ned.len()].eq_ignore_ascii_case(ned))
}

/// Extract Chocolatey/NuGet package metadata from a `.nupkg`'s nuspec, or
/// `None` when the archive or the nuspec is unusable (`extractNuspecMeta`).
pub fn extract_nuspec_meta(nupkg: &[u8]) -> Option<NuspecMeta> {
    let xml = read_nuspec_xml(nupkg)?;
    let id =
        ID_TAG_RE.captures(&xml).and_then(|c| c.get(1)).map(|m| m.as_str().trim().to_string())?;
    let version = VERSION_TAG_RE
        .captures(&xml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())?;
    let dependencies = parse_dependencies(&xml)?;
    Some(NuspecMeta {
        id,
        version,
        title: read_simple_tag(&xml, "title"),
        authors: read_simple_tag(&xml, "authors"),
        description: read_simple_tag(&xml, "description"),
        tags: read_simple_tag(&xml, "tags"),
        dependencies,
    })
}

// ---- multipart (chocolatey-multipart.ts → SDK extractMultipartFile) ----------

fn multipart_boundary(content_type: &str) -> Option<String> {
    for segment in content_type.split(';') {
        let segment = segment.trim_start();
        if segment.len() >= "boundary=".len()
            && segment[..="boundary=".len()].eq_ignore_ascii_case("boundary=")
        {
            let value = &segment["boundary=".len()..];
            if let Some(quoted) = value.strip_prefix('"') {
                let end = quoted.find('"')?;
                return Some(quoted[..end].to_string());
            }
            let bare = value.trim_end();
            if !bare.is_empty() {
                return Some(bare.to_string());
            }
        }
    }
    None
}

struct MultipartPart<'a> {
    #[allow(dead_code)]
    name: Option<String>,
    headers_lower: String,
    data: &'a [u8],
}

fn disposition_param(line: &str, param: &str) -> Option<String> {
    let colon = line.find(':')?;
    if !line[..colon].trim().eq_ignore_ascii_case("content-disposition") {
        return None;
    }
    let needle = format!("{param}=");
    for token in line[colon + 1..].split(';') {
        let token = token.trim_start();
        if token.len() >= needle.len() && token[..needle.len()].eq_ignore_ascii_case(&needle) {
            let value = &token[needle.len()..];
            return match value.strip_prefix('"') {
                Some(quoted) => Some(quoted[..quoted.find('"')?].to_string()),
                None => {
                    let bare = value.trim_end();
                    (!bare.is_empty()).then(|| bare.to_string())
                }
            };
        }
    }
    None
}

fn header_field_param(headers: &str, param: &str) -> Option<String> {
    headers.split("\r\n").find_map(|line| disposition_param(line, param))
}

fn find_subslice_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Parse every part out of a multipart body; `None` on malformation (the SDK's
/// null contract).
fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Option<Vec<MultipartPart<'a>>> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();
    let mut cursor = find_subslice_from(body, &marker, 0)?;
    let mut parts = Vec::new();
    loop {
        let headers_start = cursor + marker.len();
        if body.get(headers_start) == Some(&b'-') && body.get(headers_start + 1) == Some(&b'-') {
            break;
        }
        if body.get(headers_start..headers_start + 2) != Some(&b"\r\n"[..]) {
            return None;
        }
        let headers_start = headers_start + 2;
        let header_end = find_subslice_from(body, b"\r\n\r\n", headers_start)?;
        let headers = std::str::from_utf8(&body[headers_start..header_end]).ok()?.to_string();
        let data_start = header_end + 4;
        let next = find_subslice_from(body, &delimiter, data_start)?;
        parts.push(MultipartPart {
            headers_lower: headers.to_lowercase(),
            name: header_field_param(&headers, "name"),
            data: &body[data_start..next],
        });
        cursor = next + 2;
    }
    Some(parts)
}

/// Extract the bytes of the first file part: any part carrying a
/// `content-disposition` header wins (`extractMultipartFile` default rule).
fn extract_multipart_file<'a>(content_type: &str, body: &'a [u8]) -> Option<&'a [u8]> {
    let boundary = multipart_boundary(content_type)?;
    parse_multipart_parts(&boundary, body)?
        .into_iter()
        .find(|part| part.headers_lower.contains("content-disposition:"))
        .map(|part| part.data)
}

// ---- publish (chocolatey-publish.ts + lifecycle) ------------------------------

struct ChocolateyPublishPlan {
    lower_id: String,
    version: String,
    scope: String,
    bytes: Bytes,
    metadata: ChocolateyVersionMeta,
}

struct ChocolateyPublishError {
    message: String,
    code: Option<(RegistryErrorCode, StatusCode)>,
    status: StatusCode,
}

fn publish_error(message: &str, status: StatusCode) -> ChocolateyPublishError {
    ChocolateyPublishError { message: message.to_string(), code: None, status }
}

fn sha512_base64(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Parse a NuGet/choco push: a raw body OR multipart with the `.nupkg` as the
/// first content-disposition part; id/version derive from the embedded nuspec.
fn parse_chocolatey_publish_request(
    content_type: &str,
    body: &Bytes,
) -> Result<ChocolateyPublishPlan, ChocolateyPublishError> {
    let package_bytes: Bytes = if !content_type.contains("multipart/form-data") {
        body.clone()
    } else {
        let boundary = multipart_boundary(content_type)
            .filter(|_| content_type.len() <= 512)
            .ok_or_else(|| ChocolateyPublishError {
                message: "invalid multipart content-type".to_string(),
                code: Some((RegistryErrorCode::ManifestInvalid, StatusCode::BAD_REQUEST)),
                status: StatusCode::BAD_REQUEST,
            })?;
        let file = extract_multipart_file(&boundary, body)
            .ok_or_else(|| publish_error("missing package", StatusCode::BAD_REQUEST))?;
        Bytes::copy_from_slice(file)
    };

    let nuspec = extract_nuspec_meta(&package_bytes).ok_or_else(|| {
        publish_error("could not determine package id and version", StatusCode::BAD_REQUEST)
    })?;
    let id = validate_chocolatey_id(&nuspec.id).ok_or_else(|| ChocolateyPublishError {
        message: "invalid nuspec package id".to_string(),
        code: Some((RegistryErrorCode::ManifestInvalid, StatusCode::BAD_REQUEST)),
        status: StatusCode::BAD_REQUEST,
    })?;
    let version = normalize_chocolatey_version(&nuspec.version)
        .ok_or_else(|| publish_error("invalid package version", StatusCode::BAD_REQUEST))?;

    // Reject crafted dependency ranges before persisting so the feed can never
    // serialize a forged/malformed `<d:Dependencies>` entry.
    for dep in &nuspec.dependencies {
        if !validate_dependency(&ChocolateyDependency {
            id: dep.id.clone(),
            range: dep.range.clone(),
        }) {
            return Err(publish_error("invalid nuspec dependency", StatusCode::BAD_REQUEST));
        }
    }

    let lower_id = id.to_lowercase();
    let package_hash = sha512_base64(&package_bytes);
    let scope = chocolatey_blob_scope(&lower_id, &version);
    Ok(ChocolateyPublishPlan {
        metadata: ChocolateyVersionMeta {
            nupkg_digest: String::new(), // substituted with the stored digest
            package_hash,
            package_hash_algorithm: "SHA512",
            size: 0, // substituted with the stored size
            id,
            version: version.clone(),
            title: nuspec.title,
            authors: nuspec.authors,
            description: nuspec.description,
            tags: nuspec.tags,
            dependencies: if nuspec.dependencies.is_empty() {
                None
            } else {
                Some(
                    nuspec
                        .dependencies
                        .into_iter()
                        .map(|d| ChocolateyDependency { id: d.id, range: d.range })
                        .collect(),
                )
            },
            listed: Some(true),
        },
        lower_id,
        version,
        scope,
        bytes: package_bytes,
    })
}

/// The canonical blob/asset scope for a stored `.nupkg`.
pub fn chocolatey_blob_scope(lower_id: &str, version: &str) -> String {
    format!("{lower_id}.{version}.nupkg")
}

/// Render a publish/parse failure: `{error}` JSON with the given status (the
/// thrown `parseRegistryInput` codes render through the shared singleError
/// renderer, which emits the same shape).
fn chocolatey_error_response(err: &ChocolateyPublishError) -> RegistryResponse {
    if let Some((code, status)) = err.code {
        return registry_error_to_module_response(
            ErrorResponseKind::SingleError,
            &RegistryError::new(status, code, &err.message),
        );
    }
    let body = serde_json::to_vec(&json!({ "error": err.message })).unwrap_or_default();
    let mut res = RegistryResponse::new(Body::from(body));
    *res.status_mut() = err.status;
    res
}

/// Handle `PUT /api/v2/package`: store the `.nupkg` immutably; empty-body
/// success 201 / conflict 409 (NuGet push semantics).
async fn handle_chocolatey_publish(
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let plan = match parse_chocolatey_publish_request(content_type.unwrap_or_default(), &body) {
        Ok(plan) => plan,
        Err(err) => return chocolatey_error_response(&err),
    };

    let conflict_ctx = ctx.clone();
    let conflict_version = plan.version.clone();
    let size_bytes = plan.bytes.len() as i64;
    let meta_plan = plan.metadata.clone();
    let asset_scope = plan.scope.clone();
    let asset_lower_id = plan.lower_id.clone();
    let asset_version = plan.version.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: plan.lower_id.clone(), namespace: None },
        version: plan.version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.bytes.clone(),
            media_type: Some(NUPKG_MEDIA_TYPE.to_string()),
            kind: CHOCOLATEY_FILE_KIND.to_string(),
            scope: plan.scope.clone(),
            asset: None,
        },
        kind: CHOCOLATEY_FILE_KIND.to_string(),
        scope: plan.scope.clone(),
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            let mut meta = meta_plan.clone();
            meta.nupkg_digest = stored.digest.clone();
            meta.size = stored.size;
            meta.to_json()
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(plan.lower_id.clone()),
            version: Some(plan.version.clone()),
            media_type: Some(NUPKG_MEDIA_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |_| {
            Some(AssetWriteInput {
                role: "chocolatey_package".to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(asset_scope.clone()),
                media_type: Some(NUPKG_MEDIA_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({ "id": asset_lower_id, "version": asset_version })),
            })
        })),
        // Packages are immutable; even a retention tombstone reserves the
        // normalized version, so old bytes cannot be replaced (`versions.find`,
        // soft-deleted included).
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(async move {
                ctx.data.find_version(&handle, &version).await.unwrap_or(None).is_some()
            })
        })),
    };

    let result = publish_immutable_version_blob_response(ctx, input, None, None).await;
    match result {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

// ---- search query parsing (chocolatey-search.ts) -------------------------------

struct ChocolateySearchQuery {
    term: String,
    include_prerelease: bool,
    skip: i64,
    top: i64,
}

const MAX_SKIP: f64 = 100_000.0;
const MAX_TOP: f64 = 100.0;
const DEFAULT_TOP: i64 = 30;

fn bounded_integer(
    raw: Option<&str>,
    fallback: i64,
    min: f64,
    max: f64,
) -> Result<i64, RegistryError> {
    let Some(raw) = raw.filter(|v| !v.is_empty()) else {
        return Ok(fallback);
    };
    let parsed: f64 = raw.parse().map_err(|_| Errors::pagination_number_invalid(None))?;
    if !parsed.is_finite() || parsed.fract() != 0.0 || parsed < min {
        return Err(Errors::pagination_number_invalid(None));
    }
    Ok(parsed.min(max) as i64)
}

/// Parse a `Search()` query string into normalized paging + filter options.
fn parse_chocolatey_search_query(
    query: Option<&str>,
) -> Result<ChocolateySearchQuery, RegistryError> {
    Ok(ChocolateySearchQuery {
        term: unquote_odata_literal(query_param(query, "searchTerm").as_deref())
            .trim()
            .to_lowercase(),
        include_prerelease: query_param(query, "includePrerelease")
            .as_deref()
            .map(str::to_lowercase)
            .as_deref()
            == Some("true"),
        skip: bounded_integer(query_param(query, "$skip").as_deref(), 0, 0.0, MAX_SKIP)?,
        top: bounded_integer(query_param(query, "$top").as_deref(), DEFAULT_TOP, 0.0, MAX_TOP)?,
    })
}

/// First decoded value of one query parameter.
fn query_param(query: Option<&str>, wanted: &str) -> Option<String> {
    for pair in query?.split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && percent_encoding::percent_decode_str(key).decode_utf8_lossy() == wanted
        {
            return Some(
                percent_encoding::percent_decode_str(value).decode_utf8_lossy().to_string(),
            );
        }
    }
    None
}

/// NuGet Search() matches the term against id, title, tags, and description.
fn search_matches(term: &str, name: &str, metadata: &ChocolateyVersionMeta) -> bool {
    if term.is_empty() {
        return true;
    }
    [
        Some(name.to_string()),
        Some(metadata.id.clone()),
        metadata.title.clone(),
        metadata.tags.clone(),
        metadata.description.clone(),
    ]
    .iter()
    .flatten()
    .any(|field| field.to_lowercase().contains(term))
}

// ---- plugin --------------------------------------------------------------------

/// The Chocolatey adapter.
#[derive(Debug)]
pub struct ChocolateyAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "chocolatey",
    display_name: "Chocolatey",
    mount_segment: "chocolatey",
    aliases: &[],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &["x-nuget-apikey"],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[
        ATOM_FEED_CONTENT_TYPE,
        ATOM_ENTRY_CONTENT_TYPE,
        XML_CONTENT_TYPE,
    ],
};

/// Live versions for a package, metadata parsed + sorted ascending by version.
/// One live version ready for feed rendering: version, parsed metadata, and
/// the row timestamp the `Published` Edm.DateTime renders from.
struct FeedRow {
    version: String,
    metadata: ChocolateyVersionMeta,
    created_at: chrono::DateTime<Utc>,
}

async fn list_versions(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    include_unlisted: bool,
) -> Result<Vec<FeedRow>, RegistryError> {
    let rows = ctx.data.list_live_versions(pkg, ListVersionsOpts::default()).await?;
    let mut rows: Vec<FeedRow> = rows
        .iter()
        .filter_map(|row| {
            parse_chocolatey_version_meta(&row.metadata).map(|metadata| FeedRow {
                version: row.version.clone(),
                metadata,
                created_at: row.created_at,
            })
        })
        .filter(|row| include_unlisted || row.metadata.listed != Some(false))
        .collect();
    rows.sort_by(|a, b| compare_chocolatey_versions(&a.version, &b.version));
    Ok(rows)
}

fn require_id(id_raw: &str) -> Result<String, RegistryError> {
    validate_chocolatey_id(id_raw).ok_or_else(|| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid package id",
        )
    })
}

fn require_version_param(version_raw: &str) -> Result<String, RegistryError> {
    validate_chocolatey_version_input(version_raw).ok_or_else(|| {
        RegistryError::new(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::ManifestUnknown,
            "invalid package version",
        )
    })
}

async fn require_package(ctx: &RequestCtx, name: &str) -> Result<PackageRow, RegistryError> {
    ctx.data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
        .await?
        .ok_or_else(|| Errors::not_found(None))
}

fn xml_response(body: String, content_type: &'static str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(body));
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(content_type));
    res
}

fn feed_response(req_headers: &HeaderMap, feed: String) -> RegistryResponse {
    response_with_etag(
        req_headers,
        Bytes::copy_from_slice(feed.as_bytes()),
        &[("content-type", ATOM_FEED_CONTENT_TYPE)],
        &text_etag(&feed),
    )
}

/// Newest listed version and newest listed non-prerelease version of one
/// already-sorted-ascending row set.
fn latest_flags(rows: &[FeedRow]) -> (Option<String>, Option<String>) {
    let listed: Vec<&FeedRow> =
        rows.iter().filter(|row| row.metadata.listed != Some(false)).collect();
    let absolute_latest = listed.last().map(|row| row.version.clone());
    let stable_latest = listed
        .iter()
        .rev()
        .find(|row| !is_prerelease_chocolatey_version(&row.version))
        .map(|row| row.version.clone());
    (absolute_latest, stable_latest)
}

impl ChocolateyAdapter {
    /// `GET /api/v2[/]` — AtomPub service document.
    fn service_doc(&self, ctx: &RequestCtx) -> RegistryResponse {
        xml_response(
            build_service_document(&format!("{}/{}", ctx.base_url, ctx.repo.mount_path)),
            XML_CONTENT_TYPE,
        )
    }

    /// `GET /api/v2/$metadata` — fixed EDMX document.
    fn metadata_doc(&self) -> RegistryResponse {
        xml_response(build_metadata_document(), XML_CONTENT_TYPE)
    }

    /// `Packages()` — a feed of the latest (absolute-latest) version per package.
    async fn packages(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let base = format!("{}/{}", ctx.base_url, ctx.repo.mount_path);
        let pkgs = ctx.data.list_packages(&ctx.repo.id).await?;
        let grouped = ctx.data.list_live_versions_for_packages(&pkgs, false).await?;
        let mut entries = Vec::new();
        for pkg in &pkgs {
            let rows = grouped.get(&pkg.id).cloned().unwrap_or_default();
            let mut feed_rows: Vec<FeedRow> = rows
                .iter()
                .filter_map(|row| {
                    parse_chocolatey_version_meta(&row.metadata).map(|metadata| FeedRow {
                        version: row.version.clone(),
                        metadata,
                        created_at: row.created_at,
                    })
                })
                .collect();
            feed_rows.sort_by(|a, b| compare_chocolatey_versions(&a.version, &b.version));
            let Some(latest) = feed_rows.last() else { continue };
            // IsLatestVersion/IsAbsoluteLatestVersion compute over LISTED
            // versions only — an unlisted newest never suppresses a listed one.
            let (abs, stable) = latest_flags(&feed_rows);
            entries.push(build_entry(
                &base,
                &latest.metadata,
                stable.as_deref() == Some(latest.version.as_str()),
                abs.as_deref() == Some(latest.version.as_str()),
                &to_edm_datetime(&latest.created_at),
            ));
        }
        Ok(feed_response(req_headers, build_feed(&base, &entries)))
    }

    /// `Packages(Id='X',Version='Y')` — a single entry for one exact version.
    async fn package_entry(
        &self,
        resource: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let Some((raw_id, raw_version)) = parse_odata_key(resource) else {
            return Err(Errors::not_found(None));
        };
        let id = require_id(&raw_id)?;
        let norm_input = require_version_param(&raw_version)?;
        let norm =
            normalize_chocolatey_version(&norm_input).ok_or_else(|| Errors::not_found(None))?;
        let pkg = require_package(ctx, &id.to_lowercase()).await?;
        let rows = list_versions(ctx, &PackageHandle::from(&pkg), true).await?;
        let found = rows.iter().find(|row| row.version == norm);
        let Some(row) = found else {
            return Err(Errors::not_found(None));
        };
        let base = format!("{}/{}", ctx.base_url, ctx.repo.mount_path);
        let (abs, stable) = latest_flags(&rows);
        Ok(xml_response(
            build_entry_document(&build_entry(
                &base,
                &row.metadata,
                stable.as_deref() == Some(norm.as_str()),
                abs.as_deref() == Some(norm.as_str()),
                &to_edm_datetime(&row.created_at),
            )),
            ATOM_ENTRY_CONTENT_TYPE,
        ))
    }

    /// `FindPackagesById()?id='X'` — a feed of ALL versions of X.
    async fn find_by_id(
        &self,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let base = format!("{}/{}", ctx.base_url, ctx.repo.mount_path);
        let raw_id = unquote_odata_literal(query_param(query, "id").as_deref());
        if raw_id.is_empty() {
            return Ok(feed_response(req_headers, build_feed(&base, &[])));
        }
        let id = require_id(&raw_id)?;
        let Some(pkg) = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &id.to_lowercase())
            .await?
        else {
            return Ok(feed_response(req_headers, build_feed(&base, &[])));
        };
        let rows = list_versions(ctx, &PackageHandle::from(&pkg), true).await?;
        let (abs, stable) = latest_flags(&rows);
        let entries = rows
            .iter()
            .map(|row| {
                build_entry(
                    &base,
                    &row.metadata,
                    stable.as_deref() == Some(row.version.as_str()),
                    abs.as_deref() == Some(row.version.as_str()),
                    &to_edm_datetime(&row.created_at),
                )
            })
            .collect::<Vec<_>>();
        Ok(feed_response(req_headers, build_feed(&base, &entries)))
    }

    /// `Search()` — a feed of the latest matching version per package.
    async fn chocolatey_search(
        &self,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let base = format!("{}/{}", ctx.base_url, ctx.repo.mount_path);
        let q = parse_chocolatey_search_query(query)?;
        let mut matched: Vec<String> = Vec::new();
        let mut skipped = 0i64;
        let mut from = 0i64;
        let mut scanned = 0i64;
        while matched.len() < q.top as usize && scanned < MAX_SEARCH_SCANNED_PACKAGES {
            let size = SEARCH_PACKAGE_PAGE_SIZE.min(MAX_SEARCH_SCANNED_PACKAGES - scanned);
            let page = ctx.data.search_packages(&ctx.repo.id, "", from, size).await?;
            if page.packages.is_empty() {
                break;
            }
            scanned += page.packages.len() as i64;
            let grouped = ctx.data.list_live_versions_for_packages(&page.packages, false).await?;
            for pkg in &page.packages {
                let rows: Vec<FeedRow> = grouped
                    .get(&pkg.id)
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|row| {
                        parse_chocolatey_version_meta(&row.metadata).map(|metadata| FeedRow {
                            version: row.version.clone(),
                            metadata,
                            created_at: row.created_at,
                        })
                    })
                    .collect();
                let candidates: Vec<&FeedRow> = rows
                    .iter()
                    .filter(|row| {
                        // TS: includePrerelease ? rows : rows without prereleases.
                        q.include_prerelease
                            || !is_prerelease_chocolatey_version(&row.metadata.version)
                    })
                    .collect();
                let Some(latest) = candidates.last() else { continue };
                if !search_matches(&q.term, &pkg.name, &latest.metadata) {
                    continue;
                }
                if skipped < q.skip {
                    skipped += 1;
                    continue;
                }
                let (abs, stable) = latest_flags(&rows);
                matched.push(build_entry(
                    &base,
                    &latest.metadata,
                    stable.as_deref() == Some(latest.version.as_str()),
                    abs.as_deref() == Some(latest.version.as_str()),
                    &to_edm_datetime(&latest.created_at),
                ));
                if matched.len() >= q.top as usize {
                    break;
                }
            }
            from += page.packages.len() as i64;
            if from >= page.total {
                break;
            }
        }
        Ok(feed_response(req_headers, build_feed(&base, &matched)))
    }

    /// `GET /api/v2/package/:id/:version` — the `.nupkg` blob.
    async fn download(
        &self,
        id_raw: &str,
        version_raw: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let id = require_id(id_raw)?;
        let norm = normalize_chocolatey_version(&require_version_param(version_raw)?)
            .ok_or_else(|| Errors::not_found(None))?;
        let pkg = require_package(ctx, &id.to_lowercase()).await?;
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), &norm).await?;
        let digest = row
            .as_ref()
            .and_then(|row| parse_chocolatey_version_meta(&row.metadata))
            .map(|meta| meta.nupkg_digest)
            .ok_or_else(|| Errors::not_found(None))?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: CHOCOLATEY_FILE_KIND.to_string(),
                scope: chocolatey_blob_scope(&id.to_lowercase(), &norm),
                content_type: NUPKG_MEDIA_TYPE.to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some(blocked_by_scan_policy()),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// `DELETE /api/v2/package/:id/:version` — unlist (NuGet delisting).
    async fn unlist(
        &self,
        id_raw: &str,
        version_raw: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let id = require_id(id_raw)?;
        let norm = normalize_chocolatey_version(&require_version_param(version_raw)?)
            .ok_or_else(|| Errors::not_found(None))?;
        let pkg = require_package(ctx, &id.to_lowercase()).await?;
        let handle = PackageHandle::from(&pkg);
        let row = ctx
            .data
            .find_live_version(&handle, &norm)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let mut meta =
            parse_chocolatey_version_meta(&row.metadata).ok_or_else(|| Errors::not_found(None))?;
        meta.listed = Some(false);
        ctx.data.update_version_metadata(&row.id, meta.to_json(), None).await?;
        let mut res = RegistryResponse::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        Ok(res)
    }
}

fn chocolatey_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    parse_chocolatey_version_meta(metadata)
        .and_then(|meta| meta.dependencies)
        .map(|deps| deps.into_iter().map(|d| (d.id, d.range)).collect())
        .unwrap_or_default()
}

#[async_trait::async_trait]
impl RegistryPlugin for ChocolateyAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/api/v2", "serviceDoc"),
            RouteEntry::new(http::Method::GET, "/api/v2/", "serviceDocSlash"),
            RouteEntry::new(http::Method::GET, "/api/v2/$metadata", "metadata"),
            RouteEntry::new(http::Method::GET, "/api/v2/Packages()", "packages"),
            RouteEntry::new(http::Method::GET, "/api/v2/Packages", "packagesNoParens"),
            RouteEntry::new(http::Method::GET, "/api/v2/FindPackagesById()", "findById"),
            RouteEntry::with_flags(
                http::Method::GET,
                "/api/v2/Search()",
                "search",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            RouteEntry::new(http::Method::GET, "/api/v2/package/:id/:version", "download"),
            RouteEntry::new(http::Method::PUT, "/api/v2/package", "publish"),
            RouteEntry::new(http::Method::DELETE, "/api/v2/package/:id/:version", "unlist"),
            // The OData key segment `Packages(Id='X',Version='Y')` is one path
            // segment; this catch-all (after the literal Packages routes)
            // handles single-entry reads.
            RouteEntry::new(http::Method::GET, "/api/v2/:resource", "packageEntry"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Route param schemas reject BEFORE permission resolution, exactly like
        // the TS router's `.params({...})` specs: bad ids NAME_INVALID 400, bad
        // versions MANIFEST_UNKNOWN 404 (rendered via the shared singleError
        // envelope, matching the TS thrown-error path).
        if let Some(id) = m.param("id") {
            require_id(id)?;
        }
        if let Some(version) = m.param("version") {
            require_version_param(version)?;
        }
        let permission = by_params(vec![
            artifact_rule(ArtifactRuleOptions {
                param: "version",
                base: ArtifactParamOptions {
                    artifact_ref: Some(Arc::new(|value: &str, input: &PermissionInput| {
                        let id = input.param("id")?;
                        let norm = normalize_chocolatey_version(value)
                            .unwrap_or_else(|| value.to_string());
                        Some(chocolatey_blob_scope(&id.to_lowercase(), &norm))
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input.param("id").map(|id| id.to_lowercase())
                    })),
                    ..Default::default()
                },
            }),
            artifact_rule(ArtifactRuleOptions {
                param: "resource",
                base: ArtifactParamOptions {
                    artifact_ref: Some(Arc::new(|value: &str, _: &PermissionInput| {
                        let (id, version) = parse_odata_key(value)?;
                        let norm = normalize_chocolatey_version(&version)
                            .unwrap_or_else(|| version.clone());
                        Some(chocolatey_blob_scope(&id.to_lowercase(), &norm))
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input
                            .param("resource")
                            .and_then(parse_odata_key)
                            .map(|(id, _)| id.to_lowercase())
                    })),
                    ..Default::default()
                },
            }),
            id_package_rule(),
        ])
        .resolve_action(method, m);
        Ok(permission)
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`.
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        let req_headers = req.headers().clone();
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "serviceDoc" | "serviceDocSlash" => Ok(self.service_doc(&ctx)),
            "metadata" => Ok(self.metadata_doc()),
            "packages" | "packagesNoParens" => self.packages(&req_headers, &ctx).await,
            "findById" => self.find_by_id(req.uri().query(), &req_headers, &ctx).await,
            "search" => self.chocolatey_search(req.uri().query(), &req_headers, &ctx).await,
            "packageEntry" => self.package_entry(require_param(&m, "resource"), &ctx).await,
            "download" => {
                self.download(require_param(&m, "id"), require_param(&m, "version"), &ctx).await
            }
            "unlist" => {
                self.unlist(require_param(&m, "id"), require_param(&m, "version"), &ctx).await
            }
            "publish" => {
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                return match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await
                {
                    Ok(bytes) => {
                        handle_chocolatey_publish(content_type.as_deref(), bytes, &ctx).await
                    }
                    Err(_) => registry_error_to_module_response(
                        ErrorResponseKind::SingleError,
                        &RegistryError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            RegistryErrorCode::SizeInvalid,
                            "payload too large",
                        ),
                    ),
                };
            }
            other => {
                tracing::warn!(handler = other, "chocolatey: unknown handler");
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
            default_osv_ecosystem: Some("NuGet"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                registry::DependencyScanResult {
                    deps: chocolatey_dependency_graph(&input.metadata),
                    osv_ecosystem: Some("NuGet"),
                    purl_type: Some("nuget"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("nupkgDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

fn require_param<'a>(m: &'a RouteMatch, key: &str) -> &'a str {
    m.param(key).unwrap_or_default()
}

/// The id package rule (`packageRule({ param: "id", normalize: lower })`).
fn id_package_rule() -> registry::RegistryPermissionRule {
    package_rule(PackageRuleOptions {
        param: "id",
        base: PackageParamOptions {
            normalize: Some(Arc::new(|value: &str, _: &PermissionInput| {
                Some(value.to_lowercase())
            })),
            ..Default::default()
        },
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    // -- validation -------------------------------------------------------------

    #[test]
    fn normalizes_versions_like_nuget() {
        assert_eq!(normalize_chocolatey_version("1.2"), Some("1.2.0".into()));
        assert_eq!(normalize_chocolatey_version("1.2.3.0"), Some("1.2.3".into()));
        assert_eq!(normalize_chocolatey_version("1.2.3.4"), Some("1.2.3.4".into()));
        assert_eq!(normalize_chocolatey_version("01.02.03"), Some("1.2.3".into()));
        assert_eq!(normalize_chocolatey_version("1.2.3-Beta.1"), Some("1.2.3-beta.1".into()));
        assert_eq!(normalize_chocolatey_version("1.2.3+build.5"), Some("1.2.3".into()));
        assert_eq!(normalize_chocolatey_version("1"), None);
        assert_eq!(normalize_chocolatey_version("1.x.0"), None);
        assert_eq!(normalize_chocolatey_version("1.2.3-"), None);
        assert_eq!(normalize_chocolatey_version(""), None);
    }

    #[test]
    fn compares_versions_and_flags_prereleases() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_chocolatey_versions("1.2.3", "1.2.3-beta"), Greater);
        assert_eq!(compare_chocolatey_versions("1.2.0", "1.10.0"), Less);
        assert_eq!(compare_chocolatey_versions("1.2.3", "1.2.3"), Equal);
        assert!(is_prerelease_chocolatey_version("1.2.3-beta"));
        assert!(!is_prerelease_chocolatey_version("1.2.3"));
    }

    #[test]
    fn odata_keys_and_literals_parse_like_ts() {
        assert_eq!(
            parse_odata_key("Id='git',Version='2.43.0'"),
            Some(("git".into(), "2.43.0".into()))
        );
        assert_eq!(
            parse_odata_key("Version='2.43.0',Id='git'"),
            Some(("git".into(), "2.43.0".into()))
        );
        assert_eq!(
            parse_odata_key("Id='o''brien',Version='1.0.0'"),
            Some(("o'brien".into(), "1.0.0".into()))
        );
        assert_eq!(parse_odata_key("git"), None);
        assert_eq!(unquote_odata_literal(Some("'git'")), "git");
        assert_eq!(unquote_odata_literal(Some("'o''brien'")), "o'brien");
        assert_eq!(unquote_odata_literal(None), "");
    }

    #[test]
    fn edm_datetime_is_timezone_less_without_millis() {
        let date: DateTime<Utc> = "2026-01-02T03:04:05.678Z".parse().unwrap();
        assert_eq!(to_edm_datetime(&date), "2026-01-02T03:04:05");
        let date: DateTime<Utc> = "2026-01-02T00:00:00Z".parse().unwrap();
        assert_eq!(to_edm_datetime(&date), "2026-01-02T00:00:00");
    }

    #[test]
    fn escapes_the_five_xml_significant_characters() {
        assert_eq!(
            escape_xml("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&apos;&lt;/a&gt;"
        );
    }

    #[test]
    fn meta_round_trips_and_rejects_injection_ranges() {
        let meta = ChocolateyVersionMeta {
            nupkg_digest: format!("sha256:{}", "a".repeat(64)),
            package_hash: "abc123==".into(),
            package_hash_algorithm: "SHA512",
            size: 2048,
            id: "git".into(),
            version: "2.43.0".into(),
            title: Some("Git".into()),
            authors: Some("Git Community".into()),
            description: Some("VCS".into()),
            tags: Some("git vcs".into()),
            dependencies: Some(vec![ChocolateyDependency {
                id: "chocolatey".into(),
                range: "[0.10.3,)".into(),
            }]),
            listed: Some(true),
        };
        assert_eq!(parse_chocolatey_version_meta(&meta.to_json()), Some(meta.clone()));

        // An empty range is legal; an injected delimiter range is not.
        assert_eq!(
            parse_chocolatey_version_meta(&json!({
                "nupkgDigest": format!("sha256:{}", "a".repeat(64)),
                "packageHash": "h",
                "packageHashAlgorithm": "SHA256",
                "size": 1,
                "id": "git",
                "version": "1.0.0",
                "dependencies": [{ "id": "chocolatey", "range": "[1.0,):|evil:[9.9,)" }],
            })),
            None
        );
        assert_eq!(parse_chocolatey_version_meta(&json!({ "id": "git" })), None);

        let safe = ChocolateyDependency { id: "chocolatey".into(), range: "[0.10.3,)".into() };
        assert_eq!(encode_dependencies(&meta), "chocolatey:[0.10.3,):");
        assert!(!encode_dependencies(&meta).contains('|'));
        assert!(validate_dependency(&safe));
        assert_eq!(encode_dependencies(&meta.with_no_deps()), "");
    }

    impl ChocolateyVersionMeta {
        fn with_no_deps(&self) -> Self {
            let mut copy = self.clone();
            copy.dependencies = Some(Vec::new());
            copy
        }
    }

    // -- feed goldens -------------------------------------------------------------

    const BASE: &str = "https://registry.test/chocolatey/private";

    fn sample_meta() -> ChocolateyVersionMeta {
        ChocolateyVersionMeta {
            nupkg_digest: format!("sha256:{}", "a".repeat(64)),
            package_hash: "hashvalue==".into(),
            package_hash_algorithm: "SHA512",
            size: 4096,
            id: "Git".into(),
            version: "2.43.0".into(),
            title: Some("Git".into()),
            authors: Some("Git Community".into()),
            description: Some("VCS <tool>".into()),
            tags: Some("git vcs".into()),
            dependencies: Some(vec![ChocolateyDependency {
                id: "chocolatey".into(),
                range: "[0.10.3,)".into(),
            }]),
            listed: None,
        }
    }

    #[test]
    fn service_document_advertises_the_packages_collection() {
        let doc = build_service_document(BASE);
        assert!(doc.contains("<collection href=\"Packages\">"));
        assert!(doc.contains("<service"));
        assert!(doc.starts_with("<?xml"));
    }

    #[test]
    fn metadata_document_describes_the_v2_feed_package_entity() {
        let doc = build_metadata_document();
        assert!(doc.contains('<'));
        assert!(doc.contains("V2FeedPackage"));
        assert!(doc.contains("PackageHash"));
        assert!(doc.contains("EntitySet Name=\"Packages\""));
    }

    #[test]
    fn entry_carries_odata_properties_download_src_and_escaped_values() {
        let entry = build_entry(BASE, &sample_meta(), true, true, "2026-01-01T00:00:00.000Z");
        assert!(entry.contains("<d:Id>Git</d:Id>"));
        assert!(entry.contains("<d:Version>2.43.0</d:Version>"));
        assert!(
            entry.contains("<d:IsLatestVersion m:type=\"Edm.Boolean\">true</d:IsLatestVersion>")
        );
        assert!(entry.contains("<d:IsPrerelease m:type=\"Edm.Boolean\">false</d:IsPrerelease>"));
        assert!(entry.contains("<d:PackageHash>hashvalue==</d:PackageHash>"));
        assert!(entry.contains("<d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm>"));
        assert!(entry.contains("<d:PackageSize m:type=\"Edm.Int64\">4096</d:PackageSize>"));
        assert!(entry.contains("<d:Description>VCS &lt;tool&gt;</d:Description>"));
        // The download src lowercases the id key segment.
        assert!(entry.contains(
            "<content type=\"application/zip\" src=\"https://registry.test/chocolatey/private/api/v2/package/git/2.43.0\"/>"
        ));
    }

    #[test]
    fn renders_absent_optional_strings_as_m_null() {
        let mut meta = sample_meta();
        meta.authors = None;
        meta.description = None;
        meta.tags = None;
        let entry = build_entry(BASE, &meta, true, true, "2026-01-01T00:00:00");
        assert!(entry.contains("<d:Authors m:null=\"true\"/>"));
        assert!(entry.contains("<d:Description m:null=\"true\"/>"));
        assert!(entry.contains("<d:Tags m:null=\"true\"/>"));
        assert!(
            entry
                .contains("<d:Published m:type=\"Edm.DateTime\">2026-01-01T00:00:00</d:Published>")
        );
    }

    #[test]
    fn marks_prerelease_entries_via_isprerelease() {
        let mut meta = sample_meta();
        meta.version = "2.44.0-beta.1".into();
        let entry = build_entry(BASE, &meta, false, true, "2026-01-01T00:00:00");
        assert!(entry.contains("<d:IsPrerelease m:type=\"Edm.Boolean\">true</d:IsPrerelease>"));
    }

    #[test]
    fn feed_wraps_entries_with_atom_namespaces() {
        let feed = build_feed(BASE, &["<entry></entry>".to_string()]);
        assert!(feed.contains("xmlns=\"http://www.w3.org/2005/Atom\""));
        assert!(feed.contains("<entry></entry>"));
        assert!(feed.starts_with("<?xml"));
    }

    #[test]
    fn entry_documents_namespace_the_first_entry_tag_only() {
        let doc = build_entry_document("<entry><link/></entry>");
        assert!(doc.contains("<entry xmlns="));
        assert!(doc.matches("<entry ").count() == 1);
    }

    // -- nuspec extraction -----------------------------------------------------------

    /// Assemble a minimal single-entry zip (a `.nupkg` is a zip) like
    /// `testing/zip-fixture.ts makeStoredZip`.
    fn make_stored_zip(filename: &str, content: &[u8], method: u16) -> Vec<u8> {
        let u16b = |v: u16| vec![v as u8, (v >> 8) as u8];
        let u32b = |v: u32| vec![v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8];
        let name = filename.as_bytes().to_vec();
        let comp = if method == 0 {
            content.to_vec()
        } else {
            use flate2::Compression;
            use flate2::write::DeflateEncoder;
            use std::io::Write as _;
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(content).unwrap();
            enc.finish().unwrap()
        };
        let mut local = Vec::new();
        local.extend(u32b(0x04034b50));
        local.extend(u16b(20));
        local.extend(u16b(0));
        local.extend(u16b(method));
        local.extend(u16b(0));
        local.extend(u16b(0));
        local.extend(u32b(0));
        local.extend(u32b(comp.len() as u32));
        local.extend(u32b(content.len() as u32));
        local.extend(u16b(name.len() as u16));
        local.extend(u16b(0));
        local.extend(name.clone());
        let comp_len = comp.len();
        local.extend(comp);
        let central_offset = local.len();
        let mut central = Vec::new();
        central.extend(u32b(0x02014b50));
        central.extend(u16b(20));
        central.extend(u16b(20));
        central.extend(u16b(0));
        central.extend(u16b(method));
        central.extend(u16b(0));
        central.extend(u16b(0));
        central.extend(u32b(0));
        central.extend(u32b(comp_len as u32));
        central.extend(u32b(content.len() as u32));
        central.extend(u16b(name.len() as u16));
        central.extend(u16b(0));
        central.extend(u16b(0));
        central.extend(u16b(0));
        central.extend(u16b(0));
        central.extend(u32b(0));
        central.extend(u32b(0)); // local header offset (fixture keeps 0)
        central.extend(name);
        let mut end = Vec::new();
        end.extend(u32b(0x06054b50));
        end.extend(u16b(0));
        end.extend(u16b(0));
        end.extend(u16b(1));
        end.extend(u16b(1));
        end.extend(u32b(central.len() as u32));
        end.extend(u32b(central_offset as u32));
        end.extend(u16b(0));
        [local, central, end].concat()
    }

    #[test]
    fn extracts_id_version_and_descriptive_fields_from_a_stored_nuspec() {
        let nuspec = "<?xml version=\"1.0\"?>\n\
                       <package><metadata>\
                       <id>git</id><version>2.43.0</version>\
                       <title>Git</title><authors>Git Community</authors>\
                       <description>VCS &amp; tools</description><tags>git vcs</tags>\
                       <dependencies><dependency id=\"chocolatey\" version=\"[0.10.3,)\" /></dependencies>\
                       </metadata></package>";
        let nupkg = make_stored_zip("git.nuspec", nuspec.as_bytes(), 0);
        let meta = extract_nuspec_meta(&nupkg).expect("parses");
        assert_eq!(meta.id, "git");
        assert_eq!(meta.version, "2.43.0");
        assert_eq!(meta.title.as_deref(), Some("Git"));
        assert_eq!(meta.description.as_deref(), Some("VCS & tools"));
        assert_eq!(
            meta.dependencies,
            vec![NuspecDependency { id: "chocolatey".into(), range: "[0.10.3,)".into() }]
        );
    }

    #[test]
    fn inflates_a_deflated_nuspec_entry() {
        let xml = "<package><metadata><id>git</id><version>2.43.0</version></metadata></package>";
        let nupkg = make_stored_zip("git.nuspec", xml.as_bytes(), 8);
        let meta = extract_nuspec_meta(&nupkg).expect("parses deflated");
        assert_eq!(meta.id, "git");
        assert_eq!(meta.title, None);
    }

    #[test]
    fn non_ascii_nuspec_text_does_not_shift_or_panic_tag_offsets() {
        // `İ` lowercases to 3 bytes in some transforms; a case-transformed
        // haystack would shift offsets past char boundaries on hostile input.
        let xml = "<package><metadata><description>\u{130}nfo</description>                   <TITLE>Git</TITLE><id>git</id><version>1.0.0</version>                   </metadata></package>";
        let nupkg = make_stored_zip("git.nuspec", xml.as_bytes(), 0);
        let meta = extract_nuspec_meta(&nupkg).expect("parses");
        assert_eq!(meta.title.as_deref(), Some("Git"));
        assert_eq!(meta.id, "git");
        // And directly: find_ci offsets stay valid against the original string.
        let at = find_ci(xml, "<title>").expect("found");
        assert!(xml[at..].len() >= "<title>".len());
        assert_eq!(find_ci("", ""), Some(0));
        assert_eq!(find_ci("abc", ""), Some(0));
        assert_eq!(find_ci("abc", "abcd"), None);
    }

    #[test]
    fn ignores_nested_nuspec_files_and_malformed_archives() {
        let nupkg = make_stored_zip("tools/git.nuspec", b"<id>git</id>", 0);
        assert!(extract_nuspec_meta(&nupkg).is_none());
        assert!(extract_nuspec_meta(&[1, 2, 3]).is_none());
    }

    // -- search query parsing ------------------------------------------------------------

    #[test]
    fn parses_and_bounds_the_search_query() {
        let q = parse_chocolatey_search_query(Some("searchTerm=%27Git%27")).unwrap();
        assert_eq!(q.term, "git");
        assert!(!q.include_prerelease);

        let q = parse_chocolatey_search_query(Some(
            "searchTerm='git'&includePrerelease=true&$skip=5&$top=10",
        ))
        .unwrap();
        assert_eq!((q.term.as_str(), q.include_prerelease, q.skip, q.top), ("git", true, 5, 10));

        assert_eq!(parse_chocolatey_search_query(Some("$top=9999")).unwrap().top, 100);
        assert_eq!(parse_chocolatey_search_query(None).unwrap().top, 30);
        assert!(parse_chocolatey_search_query(Some("$skip=abc")).is_err());
        assert!(parse_chocolatey_search_query(Some("$top=-1")).is_err());
    }

    #[test]
    fn search_matches_id_title_tags_and_description() {
        let meta = sample_meta();
        assert!(search_matches("", "whatever", &meta));
        assert!(search_matches("git", "Git", &meta));
        assert!(search_matches("vcs", "other", &meta));
        assert!(!search_matches("mercurial", "other", &meta));
    }
}
