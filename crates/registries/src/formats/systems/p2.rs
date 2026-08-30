//! Eclipse P2 repository — port of `packages/registry-p2/src`
//! (`p2-adapter.ts`, `p2-xml.ts`, `p2-osgi-manifest.ts`,
//! `p2-publish-lifecycle.ts`, `p2-validation.ts`).
//!
//! A p2 director adds the repo's mount URL as an update site and fetches
//! `content.xml`/`content.jar` (metadata repository = installable units) and
//! `artifacts.xml`/`artifacts.jar` (artifact repository = mapping rules +
//! per-jar entries), both regenerated from live versions, then downloads the
//! bundle/feature jars from `/plugins/<file>` and `/features/<file>`. Publish
//! is a hootifactory extension: a `PUT` of a bundle/feature jar whose OSGi
//! manifest (Bundle-SymbolicName/Bundle-Version) we parse to derive the unit.
//!
//! Deviations from TS (documented):
//! - **manifest extraction**: the TS reader hand-rolls the zip central
//!   directory walk + raw inflate; here `META-INF/MANIFEST.MF` is located via
//!   the workspace `zip` crate (stored + deflate entries), with the same
//!   1 MiB manifest bound and the same accept/reject outcomes.
//! - **duplicate check**: TS `assets.findByScope({includeDeleted: true})`
//!   409s even tombstoned filenames; the seam's `find_asset_by_scope` only
//!   sees live assets, so a retention-deleted filename may be re-published
//!   (and then conflicts on the version row, still 409).
//! - **jar-wrapped indexes**: `content.jar`/`artifacts.jar` are built with the
//!   same hand-rolled STORED zip writer as TS (byte-identical layout).

use std::io::Read as _;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, HeaderValue, StatusCode};
use registry::{
    AssetWriteInput, AuthChallenge, Capabilities, ErrorResponseKind, ModuleDescriptor,
    NewPackageRef, PackageHandle, PackageRow, Permission, PublishImmutableVersionBlobInput,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteFlags,
    RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput,
    basic_auth_challenge, bytes_response_with_etag, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob, text_response_with_etag,
};
use serde::{Deserialize, Serialize};

/// Blob/asset kind for stored P2 bundle/feature jars.
pub const P2_JAR_KIND: &str = "p2_jar";
const JAR_MEDIA_TYPE: &str = "application/java-archive";

// ---- p2-validation.ts --------------------------------------------------------

/// OSGi Bundle-SymbolicName: letters, digits, dot, underscore, dash.
pub fn is_valid_symbolic_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// OSGi version: major[.minor[.micro[.qualifier]]].
pub fn is_valid_osgi_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || version.is_empty() {
        return false;
    }
    let (numbers, qualifier): (&[&str], Option<&str>) =
        if parts.len() == 4 { (&parts[..3], Some(parts[3])) } else { (parts.as_slice(), None) };
    if !numbers.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    qualifier.is_none_or(|q| {
        !q.is_empty() && q.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn is_sha256_digest(value: &str) -> bool {
    match value.strip_prefix("sha256:") {
        Some(hex) => hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        None => false,
    }
}

/// The served jar filename: no path separators, `^[A-Za-z0-9._-]+\.jar$`,
/// 1..=512 chars.
pub fn is_valid_jar_filename(filename: &str) -> bool {
    (1..=512).contains(&filename.len())
        && !filename.contains('/')
        && !filename.contains('\\')
        && filename.ends_with(".jar")
        && filename[..filename.len() - 4]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The kind of installable unit a stored jar represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2ArtifactKind {
    #[serde(rename = "bundle")]
    Bundle,
    #[serde(rename = "feature")]
    Feature,
}

impl P2ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::Feature => "feature",
        }
    }
}

/// What we persist per version: the OSGi coordinates plus the blob
/// coordinates the download route resolves against.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct P2VersionMeta {
    #[serde(rename = "symbolicName")]
    pub symbolic_name: String,
    pub version: String,
    pub kind: P2ArtifactKind,
    /// The served jar filename (no path separators).
    pub filename: String,
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    #[serde(rename = "sizeBytes")]
    pub size_bytes: i64,
}

/// Strict-ish read-side parse (loose object: unknown keys ignored; required
/// fields validated).
pub fn parse_p2_version_meta(value: Option<&serde_json::Value>) -> Option<P2VersionMeta> {
    let meta: P2VersionMeta = serde_json::from_value(value?.clone()).ok()?;
    let ok = is_valid_symbolic_name(&meta.symbolic_name)
        && is_valid_osgi_version(&meta.version)
        && is_valid_jar_filename(&meta.filename)
        && is_sha256_digest(&meta.blob_digest)
        && meta.size_bytes >= 0;
    ok.then_some(meta)
}

/// The jar filename a published bundle/feature is served under.
pub fn jar_filename(symbolic_name: &str, version: &str) -> String {
    format!("{symbolic_name}_{version}.jar")
}

/// Repository-relative directory each kind's jars are served from.
pub fn dir_for_kind(kind: P2ArtifactKind) -> &'static str {
    match kind {
        P2ArtifactKind::Feature => "features",
        P2ArtifactKind::Bundle => "plugins",
    }
}

/// The blob/asset scope a stored jar lives under: `<dir>/<filename>`.
pub fn p2_jar_scope(kind: P2ArtifactKind, filename: &str) -> String {
    format!("{}/{filename}", dir_for_kind(kind))
}

/// The p2 artifact classifier for the artifacts.xml entry.
pub fn classifier_for_kind(kind: P2ArtifactKind) -> &'static str {
    match kind {
        P2ArtifactKind::Feature => "org.eclipse.update.feature",
        P2ArtifactKind::Bundle => "osgi.bundle",
    }
}

/// The installable-unit id a published bundle/feature is exposed under in
/// `content.xml`. Bundles use their bare symbolic name; features use the
/// conventional `<symbolicName>.feature.group` id.
pub fn iu_id_for_unit(meta: &P2VersionMeta) -> String {
    match meta.kind {
        P2ArtifactKind::Feature => format!("{}.feature.group", meta.symbolic_name),
        P2ArtifactKind::Bundle => meta.symbolic_name.clone(),
    }
}

/// The hex sha256 of a stored blob (the `blobDigest` minus its prefix).
pub fn hex_digest(blob_digest: &str) -> &str {
    blob_digest.strip_prefix("sha256:").unwrap_or(blob_digest)
}

// ---- p2-osgi-manifest.ts -----------------------------------------------------

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MANIFEST_PATH: &str = "META-INF/MANIFEST.MF";

/// Parse the `name: value` headers of a MANIFEST.MF, unfolding RFC822-style
/// continuation lines (a leading single space continues the previous header).
/// Header names are returned lower-cased for case-insensitive lookup.
pub fn parse_manifest_headers(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut headers = std::collections::BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_value = String::new();
    let flush = |headers: &mut std::collections::BTreeMap<String, String>,
                 name: &mut Option<String>,
                 value: &mut String| {
        if let Some(n) = name.take() {
            headers.insert(n, std::mem::take(value));
        }
    };
    for line in text.split("\r\n").flat_map(|seg| seg.split(['\r', '\n'])) {
        if let Some(rest) = line.strip_prefix(' ') {
            if let Some(name) = &current_name {
                let _ = name;
                current_value.push_str(rest);
            }
            continue;
        }
        flush(&mut headers, &mut current_name, &mut current_value);
        let Some(colon) = line.find(':') else { continue };
        current_name = Some(line[..colon].trim().to_lowercase());
        current_value = line[colon + 1..].trim().to_string();
    }
    flush(&mut headers, &mut current_name, &mut current_value);
    headers
}

/// Strip trailing OSGi directives/attributes from a header value, returning
/// just the leading token (e.g. `org.example.bundle;singleton:=true`).
fn leading_token(value: &str) -> &str {
    let token = match value.find(';') {
        Some(semi) => &value[..semi],
        None => value,
    };
    token.trim()
}

/// Extracted OSGi coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsgiManifest {
    /// Bundle-SymbolicName with directives/attributes stripped.
    pub symbolic_name: String,
    /// Bundle-Version normalized (defaults to `0.0.0` per OSGi).
    pub version: String,
}

/// Locate and read `META-INF/MANIFEST.MF` from a jar (stored or deflated).
fn read_manifest_bytes(zip_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).ok()?;
    for i in 0..archive.len() {
        let file = archive.by_index(i).ok()?;
        // Jar manifest paths are case-insensitive in practice.
        if !file.name().eq_ignore_ascii_case(MANIFEST_PATH) {
            continue;
        }
        if file.size() as usize > MAX_MANIFEST_BYTES {
            return None;
        }
        let mut out = Vec::new();
        file.take((MAX_MANIFEST_BYTES + 1) as u64).read_to_end(&mut out).ok()?;
        return (out.len() <= MAX_MANIFEST_BYTES).then_some(out);
    }
    None
}

/// Extract the OSGi coordinates (Bundle-SymbolicName + Bundle-Version) from a
/// bundle/feature jar's manifest. Returns `None` when the jar has no
/// parseable manifest or is missing the required headers.
pub fn parse_osgi_manifest(jar: &[u8]) -> Option<OsgiManifest> {
    let bytes = read_manifest_bytes(jar)?;
    let text = String::from_utf8_lossy(&bytes);
    let headers = parse_manifest_headers(&text);
    let raw_symbolic = headers.get("bundle-symbolicname")?;
    let symbolic_name = leading_token(raw_symbolic);
    // Bundle-Version is optional in OSGi (defaults to 0.0.0).
    let version = headers.get("bundle-version").map(String::as_str).unwrap_or("0.0.0").trim();
    if !is_valid_symbolic_name(symbolic_name) || !is_valid_osgi_version(version) {
        return None;
    }
    Some(OsgiManifest { symbolic_name: symbolic_name.to_string(), version: version.to_string() })
}

// ---- p2-xml.ts ---------------------------------------------------------------

/// XML-escape a text/attribute value (the five predefined entities).
pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    a.cmp(b)
}

/// Deterministic ordering so regenerated documents (and their ETags) are stable.
fn sort_units(mut units: Vec<P2VersionMeta>) -> Vec<P2VersionMeta> {
    units.sort_by(|a, b| {
        compare(&a.symbolic_name, &b.symbolic_name)
            .then(compare(&a.version, &b.version))
            .then(compare(a.kind.as_str(), b.kind.as_str()))
    });
    units
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 { 0xedb88320 ^ (crc >> 1) } else { crc >> 1 };
        }
    }
    crc ^ 0xffff_ffff
}
/// A single installable unit (`<unit>`) with the capabilities it provides.
fn render_unit(unit: &P2VersionMeta) -> String {
    // The IU id is the bare symbolic name for bundles, `<name>.feature.group`
    // for features; the artifact id stays the bare symbolic name to match the
    // stored jar filename.
    let iu_id = escape_xml(&iu_id_for_unit(unit));
    let artifact_id = escape_xml(&unit.symbolic_name);
    let version = escape_xml(&unit.version);
    // Every IU MUST advertise its own id in the p2 IU namespace so a director
    // can resolve it; bundles additionally advertise the OSGi bundle capability.
    let mut provides = vec![format!(
        "        <provided namespace=\"org.eclipse.equinox.p2.iu\" name=\"{iu_id}\" version=\"{version}\"/>"
    )];
    if unit.kind == P2ArtifactKind::Bundle {
        provides.push(format!(
            "        <provided namespace=\"osgi.bundle\" name=\"{artifact_id}\" version=\"{version}\"/>"
        ));
    }
    let mut lines = vec![
        format!("    <unit id=\"{iu_id}\" version=\"{version}\">"),
        format!("      <provides size='{}'>", provides.len()),
    ];
    lines.extend(provides);
    lines.push("      </provides>".to_string());
    lines.push("      <artifacts size='1'>".to_string());
    lines.push(format!(
        "        <artifact classifier=\"{}\" id=\"{artifact_id}\" version=\"{version}\"/>",
        escape_xml(classifier_for_kind(unit.kind)),
    ));
    lines.push("      </artifacts>".to_string());
    lines.extend(render_touchpoint(unit));
    lines.push("    </unit>".to_string());
    lines.join("\n")
}

/// The p2 engine install action. Bundle units carry the OSGi touchpoint plus a
/// `manifest` instruction; feature-group units carry the null touchpoint.
fn render_touchpoint(unit: &P2VersionMeta) -> Vec<String> {
    if unit.kind == P2ArtifactKind::Feature {
        return vec!["      <touchpoint id='null' version='0.0.0'/>".to_string()];
    }
    let manifest = escape_xml(&format!(
        "Bundle-SymbolicName: {}\nBundle-Version: {}\n",
        unit.symbolic_name, unit.version
    ));
    vec![
        "      <touchpoint id='org.eclipse.equinox.p2.osgi' version='1.0.0'/>".to_string(),
        "      <touchpointData size='1'>".to_string(),
        "        <instructions size='1'>".to_string(),
        format!("          <instruction key='manifest'>{manifest}</instruction>"),
        "        </instructions>".to_string(),
        "      </touchpointData>".to_string(),
    ]
}

/// A content-derived, deterministic `p2.timestamp` (epoch millis). Stable
/// across identical reads and changes whenever the unit set changes.
fn repository_timestamp(units: &[P2VersionMeta]) -> String {
    let fingerprint = units
        .iter()
        .map(|u| format!("{}:{}:{}:{}", u.kind.as_str(), u.symbolic_name, u.version, u.blob_digest))
        .collect::<Vec<_>>()
        .join("\n");
    let hex = registry::sha1_hex_text(&fingerprint);
    let prefix = &hex[..hex.len().min(12)];
    let n = u64::from_str_radix(prefix, 16).unwrap_or(0);
    ((n % 9_000_000_000_000) + 1_000_000_000_000).to_string()
}

/// Repository-level `<properties>` shared by content.xml and artifacts.xml.
fn repository_properties(timestamp: &str) -> Vec<String> {
    vec![
        "  <properties size='2'>".to_string(),
        format!("    <property name='p2.timestamp' value='{timestamp}'/>"),
        "    <property name='p2.compressed' value='false'/>".to_string(),
        "  </properties>".to_string(),
    ]
}

/// Serialize the metadata repository (`content.xml`) from live installable units.
pub fn build_content_xml(repository_name: &str, units: &[P2VersionMeta]) -> String {
    let sorted = sort_units(units.to_vec());
    let body = sorted.iter().map(render_unit).collect::<Vec<_>>().join("\n");
    let mut lines = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        "<?metadataRepository version='1.1.0'?>".to_string(),
        format!(
            "<repository name=\"{}\" type=\"org.eclipse.equinox.p2.metadata.repository.simpleRepository\" version=\"1\">",
            escape_xml(repository_name),
        ),
    ];
    lines.extend(repository_properties(&repository_timestamp(&sorted)));
    lines.push(format!("  <units size='{}'>", sorted.len()));
    if !body.is_empty() {
        lines.push(body);
    }
    lines.push("  </units>".to_string());
    lines.push("</repository>".to_string());
    lines.push(String::new());
    lines.join("\n")
}

/// A single `<artifact>` element keyed by `(classifier, id, version)`.
fn render_artifact(unit: &P2VersionMeta) -> String {
    let id = escape_xml(&unit.symbolic_name);
    let version = escape_xml(&unit.version);
    let classifier = escape_xml(classifier_for_kind(unit.kind));
    // Jars are STORED, so artifact.size == download.size. The sha-256
    // checksum lets the director integrity-verify the download.
    format!(
        "    <artifact classifier=\"{classifier}\" id=\"{id}\" version=\"{version}\">\n\
         \x20     <properties size='3'>\n\
         \x20       <property name='artifact.size' value='{}'/>\n\
         \x20       <property name='download.size' value='{}'/>\n\
         \x20       <property name='download.checksum.sha-256' value='{}'/>\n\
         \x20     </properties>\n\
         \x20   </artifact>",
        unit.size_bytes,
        unit.size_bytes,
        escape_xml(hex_digest(&unit.blob_digest)),
    )
}

// P2 mapping-rule output templates are literal strings interpreted by the p2
// director (it substitutes `${repoUrl}`/`${id}`/`${version}`).
const RULE_BUNDLE: &str = "    <rule filter='(&amp; (classifier=osgi.bundle))' output='${repoUrl}/plugins/${id}_${version}.jar'/>";
const RULE_FEATURE: &str = "    <rule filter='(&amp; (classifier=org.eclipse.update.feature))' output='${repoUrl}/features/${id}_${version}.jar'/>";

/// Serialize the artifact repository (`artifacts.xml`) from live units.
pub fn build_artifacts_xml(repository_name: &str, units: &[P2VersionMeta]) -> String {
    let sorted = sort_units(units.to_vec());
    let body = sorted.iter().map(render_artifact).collect::<Vec<_>>().join("\n");
    let mut lines = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        "<?artifactRepository version='1.1.0'?>".to_string(),
        format!(
            "<repository name=\"{}\" type=\"org.eclipse.equinox.p2.artifact.repository.simpleRepository\" version=\"1\">",
            escape_xml(repository_name),
        ),
    ];
    lines.extend(repository_properties(&repository_timestamp(&sorted)));
    lines.push("  <mappings size='2'>".to_string());
    lines.push(RULE_BUNDLE.to_string());
    lines.push(RULE_FEATURE.to_string());
    lines.push("  </mappings>".to_string());
    lines.push(format!("  <artifacts size='{}'>", sorted.len()));
    if !body.is_empty() {
        lines.push(body);
    }
    lines.push("  </artifacts>".to_string());
    lines.push("</repository>".to_string());
    lines.push(String::new());
    lines.join("\n")
}

/// Wrap an XML document into a single-entry, STORED (uncompressed) jar/zip
/// whose entry name is `entryName` (e.g. `content.xml`). P2 serves
/// `content.jar`/`artifacts.jar` as jar-zipped copies of the `.xml`; the
/// STORED method keeps the serializer dependency-free and deterministic.
pub fn zip_single_entry(entry_name: &str, data: &[u8]) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let crc = crc32(data);
    let size = data.len() as u32;
    let name_len = name_bytes.len() as u16;

    let mut local = Vec::with_capacity(30 + name_bytes.len());
    local.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // local file header signature
    local.extend_from_slice(&20u16.to_le_bytes()); // version needed
    local.extend_from_slice(&0u16.to_le_bytes()); // flags
    local.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
    local.extend_from_slice(&0u16.to_le_bytes()); // mod time
    local.extend_from_slice(&0x21u16.to_le_bytes()); // mod date (1980-01-01)
    local.extend_from_slice(&crc.to_le_bytes());
    local.extend_from_slice(&size.to_le_bytes()); // compressed size
    local.extend_from_slice(&size.to_le_bytes()); // uncompressed size
    local.extend_from_slice(&name_len.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes()); // extra length
    local.extend_from_slice(name_bytes);

    let mut central = Vec::with_capacity(46 + name_bytes.len());
    central.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // central dir header signature
    central.extend_from_slice(&20u16.to_le_bytes()); // version made by
    central.extend_from_slice(&20u16.to_le_bytes()); // version needed
    central.extend_from_slice(&0u16.to_le_bytes()); // flags
    central.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
    central.extend_from_slice(&0u16.to_le_bytes()); // mod time
    central.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
    central.extend_from_slice(&crc.to_le_bytes());
    central.extend_from_slice(&size.to_le_bytes()); // compressed size
    central.extend_from_slice(&size.to_le_bytes()); // uncompressed size
    central.extend_from_slice(&name_len.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes()); // extra length
    central.extend_from_slice(&0u16.to_le_bytes()); // comment length
    central.extend_from_slice(&0u16.to_le_bytes()); // disk number
    central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    central.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    central.extend_from_slice(name_bytes);

    let local_end = (local.len() + data.len()) as u32;
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // EOCD signature
    eocd.extend_from_slice(&0u16.to_le_bytes()); // disk
    eocd.extend_from_slice(&0u16.to_le_bytes()); // central dir start disk
    eocd.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
    eocd.extend_from_slice(&1u16.to_le_bytes()); // total entries
    eocd.extend_from_slice(&(central.len() as u32).to_le_bytes()); // central dir size
    eocd.extend_from_slice(&local_end.to_le_bytes()); // central dir offset
    eocd.extend_from_slice(&0u16.to_le_bytes()); // comment length

    let mut out = local;
    out.extend_from_slice(data);
    out.extend_from_slice(&central);
    out.extend_from_slice(&eocd);
    out
}

// ---- publish lifecycle (p2-publish-lifecycle.ts) ------------------------------

fn json_status(status: StatusCode, body: &serde_json::Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    let mut res = RegistryResponse::new(Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

/// Publish a bundle/feature jar: parse its OSGi manifest, store the jar as an
/// immutable version blob keyed by the symbolic name, and record the
/// coordinates the download + index routes resolve against. A re-publish of
/// an existing (symbolicName, version) conflicts.
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_p2_publish(
    kind: P2ArtifactKind,
    url_filename: Option<&str>,
    jar: Bytes,
    ctx: &RequestCtx,
) -> RegistryResponse {
    if jar.is_empty() {
        return json_status(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "empty request body" }),
        );
    }
    let Some(manifest) = parse_osgi_manifest(&jar) else {
        return json_status(
            StatusCode::UNPROCESSABLE_ENTITY,
            &serde_json::json!({ "error": "jar is missing a parseable OSGi Bundle-SymbolicName manifest" }),
        );
    };
    let symbolic_name = manifest.symbolic_name;
    let version = manifest.version;
    let filename = jar_filename(&symbolic_name, &version);

    if let Some(url_filename) = url_filename
        && url_filename != filename
    {
        return json_status(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({
                "error": format!("upload filename '{url_filename}' does not match jar manifest '{filename}'")
            }),
        );
    }

    let scope = p2_jar_scope(kind, &filename);

    // The served filename maps (symbolicName, version) non-injectively ('_' is
    // legal in both), so a different coordinate pair can derive an
    // already-served filename. Jars are immutable per filename: reject
    // re-publish (TS also rejects tombstoned assets; see module deviation note).
    if ctx.data.find_asset_by_scope(P2_JAR_KIND, &scope).await.map(|a| a.is_some()).unwrap_or(false)
    {
        return json_status(
            StatusCode::CONFLICT,
            &serde_json::json!({ "error": "artifact filename already exists" }),
        );
    }

    let size_bytes = jar.len() as i64;
    let meta_symbolic = symbolic_name.clone();
    let meta_version = version.clone();
    let meta_filename = filename.clone();
    let meta_kind = kind;
    let asset_symbolic = symbolic_name.clone();
    let asset_version = version.clone();
    let asset_kind = kind;
    let scope_for_asset = scope.clone();
    let conflict_ctx = ctx.clone();
    let conflict_version = version.clone();
    let success =
        (symbolic_name.clone(), version.clone(), kind.as_str().to_string(), filename.clone());

    match publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: symbolic_name.clone(), namespace: None },
            version: version.clone(),
            blob: StoreBlobWithRefInput {
                data: jar,
                media_type: Some(JAR_MEDIA_TYPE.to_string()),
                kind: P2_JAR_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: P2_JAR_KIND.into(),
            scope,
            metadata_fn: std::sync::Arc::new(move |stored: &registry::StoredBlob| {
                serde_json::json!({
                    "symbolicName": meta_symbolic,
                    "version": meta_version,
                    "kind": meta_kind.as_str(),
                    "filename": meta_filename,
                    "blobDigest": stored.digest,
                    "sizeBytes": stored.size,
                })
            }),
            size_bytes,
            scan: ScanTag {
                name: Some(symbolic_name.clone()),
                version: Some(version.clone()),
                media_type: Some(JAR_MEDIA_TYPE.to_string()),
            },
            asset_fn: Some(std::sync::Arc::new(move |stored: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: P2_JAR_KIND.into(),
                    package: None,
                    scope: Some(scope_for_asset.clone()),
                    path: Some(scope_for_asset.clone()),
                    media_type: Some(JAR_MEDIA_TYPE.to_string()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "symbolicName": asset_symbolic,
                        "version": asset_version,
                        "kind": asset_kind.as_str(),
                        "sha256": stored.digest,
                    })),
                })
            })),
            version_conflict: Some(std::sync::Arc::new(move |pkg: &PackageRow| {
                let ctx = conflict_ctx.clone();
                let version = conflict_version.clone();
                let handle = PackageHandle::from(pkg);
                Box::pin(async move {
                    ctx.data.version_exists(&handle, &version).await.unwrap_or(false)
                })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
            })),
        },
        // Success: 201 { ok, symbolicName, version, kind, filename }.
        Some(std::sync::Arc::new(move |_success_row: &registry::PublishSuccess| {
            let (symbolic_name, version, kind, filename) = success.clone();
            Box::pin(async move {
                json_status(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "ok": true,
                        "symbolicName": symbolic_name,
                        "version": version,
                        "kind": kind,
                        "filename": filename,
                    }),
                )
            })
                as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
        })),
        // Conflict: 409 { error: "version already exists" }.
        Some(std::sync::Arc::new(|_pkg: &PackageRow| {
            Box::pin(async move {
                json_status(
                    StatusCode::CONFLICT,
                    &serde_json::json!({ "error": "version already exists" }),
                )
            })
                as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

// ---- plugin ------------------------------------------------------------------

/// The Eclipse P2 registry adapter.
#[derive(Debug)]
pub struct P2Adapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "p2",
    display_name: "Eclipse P2",
    mount_segment: "p2",
    aliases: &[],
    // Not `proxyable`: there is no upstream-mirror `proxyIngest`
    // implementation, so declaring it would advertise unsupported proxy repos.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // TS: `.compressibleHandlers("contentXml", "artifactsXml")` — handler ids.
    compressible_content_types: &[],
};

/// The `p2.index` property document: pins the `.xml`-first factory order so a
/// director reads content.xml/artifacts.xml directly and skips the exhaustive
/// format probe. `,!` terminates the search so the director never probes `.jar`.
const P2_INDEX_BODY: &str = "version = 1\nmetadata.repository.factory.order = content.xml,!\nartifact.repository.factory.order = artifacts.xml,!\n";

/// Collect every live installable unit across all packages for index
/// regeneration.
async fn live_units(ctx: &RequestCtx) -> Result<Vec<P2VersionMeta>, RegistryError> {
    let packages = ctx.data.list_packages(&ctx.repo.id).await?;
    if packages.is_empty() {
        return Ok(Vec::new());
    }
    let versions_by_package = ctx.data.list_live_versions_for_packages(&packages, false).await?;
    let mut units = Vec::new();
    for pkg in &packages {
        for row in versions_by_package.get(&pkg.id).into_iter().flatten() {
            if let Some(meta) = parse_p2_version_meta(Some(&row.metadata)) {
                units.push(meta);
            }
        }
    }
    Ok(units)
}

impl P2Adapter {
    /// Serve the XML directly, or jar-zipped (STORED) for `.jar` routes.
    fn serve_xml(
        &self,
        req_headers: &HeaderMap,
        xml: &str,
        jar_entry_name: Option<&str>,
    ) -> RegistryResponse {
        match jar_entry_name {
            None => text_response_with_etag(
                req_headers,
                xml,
                &[("content-type", "application/xml; charset=utf-8")],
            ),
            Some(entry) => {
                let jar = zip_single_entry(entry, xml.as_bytes());
                bytes_response_with_etag(
                    req_headers,
                    &jar,
                    &[("content-type", JAR_MEDIA_TYPE)],
                    None,
                )
            }
        }
    }

    /// `GET /plugins/<file>` or `/features/<file>` — serve a stored jar blob.
    async fn download(
        &self,
        kind: P2ArtifactKind,
        filename: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if !is_valid_jar_filename(filename) {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid jar filename",
            ));
        }
        let scope = p2_jar_scope(kind, filename);
        let Some(asset) = ctx.data.find_asset_by_scope(P2_JAR_KIND, &scope).await? else {
            return Err(Errors::not_found(None));
        };
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: P2_JAR_KIND.into(),
                scope,
                content_type: JAR_MEDIA_TYPE.to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some(blocked_response()),
                req_headers: Some(req_headers.clone()),
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

fn blocked_response() -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from("artifact blocked by scan policy"));
    *res.status_mut() = StatusCode::FORBIDDEN;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

#[async_trait::async_trait]
impl RegistryPlugin for P2Adapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        let service_index = |pattern: &'static str, handler: &'static str| {
            RouteEntry::with_flags(
                http::Method::GET,
                pattern,
                handler,
                RouteFlags { service_index: true, ..RouteFlags::none() },
            )
        };
        vec![
            // Service-discovery probe + literal index documents declared before
            // the plugins/features catch-alls. They are repo-wide aggregate
            // indexes, so a virtual repo serves them directly (`serviceIndex`).
            service_index("/p2.index", "p2Index"),
            service_index("/content.xml", "contentXml"),
            service_index("/content.jar", "contentJar"),
            service_index("/artifacts.xml", "artifactsXml"),
            service_index("/artifacts.jar", "artifactsJar"),
            RouteEntry::new(http::Method::GET, "/plugins/:filename", "downloadBundle"),
            RouteEntry::new(http::Method::GET, "/features/:filename", "downloadFeature"),
            RouteEntry::new(http::Method::PUT, "/plugins/:filename", "publishBundle"),
            RouteEntry::new(http::Method::PUT, "/features/:filename", "publishFeature"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Download routes' `:filename` param schema rejects with NAME_INVALID
        // before permission resolution; publish validates in-handler (the
        // manifest-derived filename decides).
        let handler = m.entry.handler_id;
        if let Some(filename) = m.param("filename") {
            let is_download = handler.starts_with("download");
            if is_download && !is_valid_jar_filename(filename) {
                return Err(RegistryError::new(
                    StatusCode::BAD_REQUEST,
                    RegistryErrorCode::NameInvalid,
                    "invalid jar filename",
                ));
            }
            // Artifact-scoped permission for download/publish handlers, keyed
            // on the kind-scoped jar scope (TS artifactRule normalize).
            if handler.starts_with("download") || handler.starts_with("publish") {
                let kind = if handler.ends_with("Feature") {
                    P2ArtifactKind::Feature
                } else {
                    P2ArtifactKind::Bundle
                };
                if is_valid_jar_filename(filename) {
                    let mut permission = Permission::new(
                        if *method == http::Method::GET || *method == http::Method::HEAD {
                            types::Action::Read
                        } else {
                            types::Action::Write
                        },
                    );
                    permission.resource = Some(registry::PermissionResource::Artifact {
                        artifact_ref: p2_jar_scope(kind, filename),
                        package_name: None,
                    });
                    return Ok(permission);
                }
            }
        }
        Ok(Permission::new(if *method == http::Method::GET || *method == http::Method::HEAD {
            types::Action::Read
        } else {
            types::Action::Write
        }))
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
            "p2Index" => {
                let headers = req.headers().clone();
                Ok(text_response_with_etag(
                    &headers,
                    P2_INDEX_BODY,
                    &[("content-type", "text/plain; charset=utf-8")],
                ))
            }
            "contentXml" | "contentJar" => {
                let headers = req.headers().clone();
                match live_units(&ctx).await {
                    Ok(units) => {
                        let xml = build_content_xml(&ctx.repo.mount_path, &units);
                        Ok(self.serve_xml(
                            &headers,
                            &xml,
                            (handler_id == "contentJar").then_some("content.xml"),
                        ))
                    }
                    Err(err) => Err(err),
                }
            }
            "artifactsXml" | "artifactsJar" => {
                let headers = req.headers().clone();
                match live_units(&ctx).await {
                    Ok(units) => {
                        let xml = build_artifacts_xml(&ctx.repo.mount_path, &units);
                        Ok(self.serve_xml(
                            &headers,
                            &xml,
                            (handler_id == "artifactsJar").then_some("artifacts.xml"),
                        ))
                    }
                    Err(err) => Err(err),
                }
            }
            "downloadBundle" | "downloadFeature" => {
                let filename = m.param("filename").unwrap_or_default().to_string();
                let kind = if handler_id == "downloadFeature" {
                    P2ArtifactKind::Feature
                } else {
                    P2ArtifactKind::Bundle
                };
                let headers = req.headers().clone();
                self.download(kind, &filename, &headers, &ctx).await
            }
            "publishBundle" | "publishFeature" => {
                let kind = if handler_id == "publishFeature" {
                    P2ArtifactKind::Feature
                } else {
                    P2ArtifactKind::Bundle
                };
                let url_filename = m.param("filename").map(str::to_string);
                let (_, body) = req.into_parts();
                let jar =
                    match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                        Ok(data) => data,
                        Err(_) => {
                            return json_status(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                &serde_json::json!({ "error": "payload too large" }),
                            );
                        }
                    };
                return handle_p2_publish(kind, url_filename.as_deref(), jar, &ctx).await;
            }
            other => {
                tracing::warn!(handler = other, "p2: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        // TS: defaultOsvEcosystem undefined; referencedDigests blobDigest.
        Some(ScanProvider {
            referenced_digests: Some(std::sync::Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("blobDigest")
                    .and_then(serde_json::Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

#[allow(dead_code)]
fn _unused_markers(_: &Bytes, _: &OsgiManifest) {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // ---- p2-validation.test.ts ----

    #[test]
    fn accepts_well_formed_osgi_symbolic_names() {
        assert!(is_valid_symbolic_name("org.example.bundle"));
        assert!(is_valid_symbolic_name("a-b_c.d"));
        assert!(!is_valid_symbolic_name("bad name"));
        assert!(!is_valid_symbolic_name("a/b"));
    }

    #[test]
    fn accepts_osgi_versions_with_optional_qualifier() {
        assert!(is_valid_osgi_version("1"));
        assert!(is_valid_osgi_version("1.2"));
        assert!(is_valid_osgi_version("1.2.3"));
        assert!(is_valid_osgi_version("1.2.3.qualifier"));
        assert!(!is_valid_osgi_version("1.2.3.4.5"));
        assert!(!is_valid_osgi_version("v1.2.3"));
        assert!(!is_valid_osgi_version("1.2.3!"));
    }

    #[test]
    fn kind_helpers_match_ts() {
        assert_eq!(dir_for_kind(P2ArtifactKind::Bundle), "plugins");
        assert_eq!(dir_for_kind(P2ArtifactKind::Feature), "features");
        assert_eq!(classifier_for_kind(P2ArtifactKind::Bundle), "osgi.bundle");
        assert_eq!(classifier_for_kind(P2ArtifactKind::Feature), "org.eclipse.update.feature");
        assert_eq!(jar_filename("a.b", "1.2.3"), "a.b_1.2.3.jar");
        assert_eq!(p2_jar_scope(P2ArtifactKind::Bundle, "a.b_1.2.3.jar"), "plugins/a.b_1.2.3.jar");
        assert_eq!(
            p2_jar_scope(P2ArtifactKind::Feature, "a.b_1.2.3.jar"),
            "features/a.b_1.2.3.jar"
        );
    }

    #[test]
    fn jar_filenames_reject_paths_and_non_jar() {
        assert!(is_valid_jar_filename("a.b_1.2.3.jar"));
        assert!(!is_valid_jar_filename("a/b.jar"));
        assert!(!is_valid_jar_filename("a.txt"));
    }

    #[test]
    fn parse_p2_version_meta_round_trips_and_rejects_garbage() {
        let meta = P2VersionMeta {
            symbolic_name: "a.b".into(),
            version: "1.2.3".into(),
            kind: P2ArtifactKind::Bundle,
            filename: "a.b_1.2.3.jar".into(),
            blob_digest: DIGEST.into(),
            size_bytes: 10,
        };
        let json = serde_json::to_value(&meta).unwrap();
        assert_eq!(parse_p2_version_meta(Some(&json)), Some(meta));
        // Missing required fields.
        assert!(
            parse_p2_version_meta(Some(&serde_json::json!({ "symbolicName": "a.b" }))).is_none()
        );
        assert!(parse_p2_version_meta(None).is_none());
        // A filename with path separators is rejected.
        let escaping = serde_json::json!({
            "symbolicName": "a.b", "version": "1.2.3", "kind": "bundle",
            "filename": "../escape.jar", "blobDigest": DIGEST, "sizeBytes": 10,
        });
        assert!(parse_p2_version_meta(Some(&escaping)).is_none());
    }

    // ---- p2-xml.test.ts ----

    #[test]
    fn escape_xml_escapes_the_five_predefined_entities() {
        assert_eq!(escape_xml("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
    }

    fn unit(symbolic_name: &str, version: &str, kind: P2ArtifactKind) -> P2VersionMeta {
        P2VersionMeta {
            symbolic_name: symbolic_name.to_string(),
            version: version.to_string(),
            kind,
            filename: format!("{symbolic_name}_{version}.jar"),
            blob_digest: DIGEST.to_string(),
            size_bytes: 4096,
        }
    }

    #[test]
    fn content_xml_renders_a_metadata_repository_with_one_unit() {
        let xml = build_content_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<?metadataRepository version='1.1.0'?>"));
        assert!(xml.contains(
            "<repository name=\"acme/repo\" type=\"org.eclipse.equinox.p2.metadata.repository.simpleRepository\" version=\"1\">"
        ));
        assert!(xml.contains("<units size='1'>"));
        assert!(xml.contains("<unit id=\"org.example.bundle\" version=\"1.2.3\">"));
        assert!(xml.contains(
            "<artifact classifier=\"osgi.bundle\" id=\"org.example.bundle\" version=\"1.2.3\"/>"
        ));
    }

    #[test]
    fn bundle_units_self_advertise_in_both_namespaces() {
        let xml = build_content_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<provides size='2'>"));
        assert!(xml.contains(
            "<provided namespace=\"org.eclipse.equinox.p2.iu\" name=\"org.example.bundle\" version=\"1.2.3\"/>"
        ));
        assert!(xml.contains(
            "<provided namespace=\"osgi.bundle\" name=\"org.example.bundle\" version=\"1.2.3\"/>"
        ));
    }

    #[test]
    fn bundle_units_carry_the_osgi_touchpoint_and_manifest_instruction() {
        let xml = build_content_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<touchpoint id='org.eclipse.equinox.p2.osgi' version='1.0.0'/>"));
        assert!(xml.contains("<instruction key='manifest'>"));
        assert!(xml.contains("Bundle-SymbolicName: org.example.bundle"));
        assert!(xml.contains("Bundle-Version: 1.2.3"));
    }

    #[test]
    fn features_use_the_feature_group_iu_id_and_null_touchpoint() {
        let xml = build_content_xml(
            "acme/repo",
            &[unit("org.example.feature", "1.2.3", P2ArtifactKind::Feature)],
        );
        assert!(xml.contains("<unit id=\"org.example.feature.feature.group\" version=\"1.2.3\">"));
        assert!(xml.contains(
            "<provided namespace=\"org.eclipse.equinox.p2.iu\" name=\"org.example.feature.feature.group\" version=\"1.2.3\"/>"
        ));
        assert!(xml.contains("<touchpoint id='null' version='0.0.0'/>"));
        assert!(xml.contains(
            "<artifact classifier=\"org.eclipse.update.feature\" id=\"org.example.feature\" version=\"1.2.3\"/>"
        ));
    }

    #[test]
    fn repository_properties_include_a_deterministic_timestamp() {
        let xml = build_content_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<properties size='2'>"));
        assert!(xml.contains("<property name='p2.compressed' value='false'/>"));
        // The timestamp is a stable 13-digit epoch-millis value.
        let ts_pos = xml.find("p2.timestamp' value='").unwrap();
        let ts: &str = xml[ts_pos + "p2.timestamp' value='".len()..].split('\'').next().unwrap();
        assert_eq!(ts.len(), 13);
        // Deterministic across builds.
        let again = build_content_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert_eq!(xml, again);
    }

    #[test]
    fn an_empty_repository_renders_zero_units() {
        let xml = build_content_xml("acme/repo", &[]);
        assert!(xml.contains("<units size='0'>"));
        assert!(!xml.contains("<unit "));
    }

    #[test]
    fn units_are_sorted_deterministically() {
        let a = unit("a.bundle", "1.2.3", P2ArtifactKind::Bundle);
        let b = unit("b.bundle", "1.2.3", P2ArtifactKind::Bundle);
        assert_eq!(
            build_content_xml("acme/repo", &[b.clone(), a.clone()]),
            build_content_xml("acme/repo", &[a, b])
        );
    }

    #[test]
    fn artifacts_xml_renders_mapping_rules_for_both_classifiers() {
        let xml = build_artifacts_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<?artifactRepository version='1.1.0'?>"));
        assert!(xml.contains(
            "<rule filter='(&amp; (classifier=osgi.bundle))' output='${repoUrl}/plugins/${id}_${version}.jar'/>"
        ));
        assert!(xml.contains(
            "<rule filter='(&amp; (classifier=org.eclipse.update.feature))' output='${repoUrl}/features/${id}_${version}.jar'/>"
        ));
    }

    #[test]
    fn artifacts_xml_renders_one_artifact_per_unit_with_size_and_checksum() {
        let xml = build_artifacts_xml(
            "acme/repo",
            &[unit("org.example.bundle", "1.2.3", P2ArtifactKind::Bundle)],
        );
        assert!(xml.contains("<artifacts size='1'>"));
        assert!(xml.contains(
            "<artifact classifier=\"osgi.bundle\" id=\"org.example.bundle\" version=\"1.2.3\">"
        ));
        assert!(xml.contains("<properties size='3'>"));
        assert!(xml.contains("<property name='artifact.size' value='4096'/>"));
        assert!(xml.contains("<property name='download.size' value='4096'/>"));
        assert!(xml.contains(&format!(
            "<property name='download.checksum.sha-256' value='{}'/>",
            "a".repeat(64)
        )));
    }

    #[test]
    fn zip_single_entry_produces_a_parseable_stored_zip() {
        let payload = b"<repository/>";
        let jar = zip_single_entry("content.xml", payload);
        // Local file header signature at the start.
        assert_eq!(&jar[..4], &[0x50, 0x4b, 0x03, 0x04]);
        // EOCD signature at the tail.
        assert_eq!(&jar[jar.len() - 22..jar.len() - 18], &[0x50, 0x4b, 0x05, 0x06]);
        // The stored payload is embedded uncompressed.
        let start = 30 + "content.xml".len();
        assert_eq!(&jar[start..start + payload.len()], payload);
    }

    #[test]
    fn zip_single_entry_is_deterministic() {
        let data = b"same";
        assert_eq!(zip_single_entry("a.xml", data), zip_single_entry("a.xml", data));
    }

    // ---- p2-osgi-manifest.test.ts ----

    fn jar_with_manifest(manifest: &str) -> Vec<u8> {
        zip_single_entry("META-INF/MANIFEST.MF", manifest.as_bytes())
    }

    const MANIFEST: &str = "Manifest-Version: 1.0\r\nBundle-ManifestVersion: 2\r\nBundle-SymbolicName: org.example.bundle;singleton:=true\r\nBundle-Version: 1.2.3.qualifier\r\nBundle-Name: Example Bundle\r\n";

    #[test]
    fn parses_headers_lowercasing_names() {
        let headers = parse_manifest_headers(MANIFEST);
        assert_eq!(
            headers.get("bundle-symbolicname").unwrap(),
            "org.example.bundle;singleton:=true"
        );
        assert_eq!(headers.get("bundle-version").unwrap(), "1.2.3.qualifier");
        assert_eq!(headers.get("manifest-version").unwrap(), "1.0");
    }

    #[test]
    fn unfolds_rfc822_continuation_lines() {
        let folded = "Bundle-SymbolicName: org.example\r\n .bundle.long\r\n";
        assert_eq!(
            parse_manifest_headers(folded).get("bundle-symbolicname").unwrap(),
            "org.example.bundle.long"
        );
    }

    #[test]
    fn tolerates_bare_lf_line_endings() {
        let headers = parse_manifest_headers("Bundle-SymbolicName: a.b\nBundle-Version: 1.0.0\n");
        assert_eq!(headers.get("bundle-symbolicname").unwrap(), "a.b");
        assert_eq!(headers.get("bundle-version").unwrap(), "1.0.0");
    }

    #[test]
    fn extracts_symbolic_name_and_version_from_a_jar() {
        assert_eq!(
            parse_osgi_manifest(&jar_with_manifest(MANIFEST)),
            Some(OsgiManifest {
                symbolic_name: "org.example.bundle".into(),
                version: "1.2.3.qualifier".into(),
            })
        );
    }

    #[test]
    fn defaults_bundle_version_to_zero_zero_zero() {
        let manifest = "Bundle-SymbolicName: org.example.nover\r\n";
        assert_eq!(
            parse_osgi_manifest(&jar_with_manifest(manifest)),
            Some(OsgiManifest {
                symbolic_name: "org.example.nover".into(),
                version: "0.0.0".into()
            })
        );
    }

    #[test]
    fn returns_none_without_symbolic_name() {
        let manifest = "Bundle-Version: 1.0.0\r\n";
        assert_eq!(parse_osgi_manifest(&jar_with_manifest(manifest)), None);
    }

    #[test]
    fn returns_none_for_manifestless_or_non_zip_blobs() {
        assert_eq!(parse_osgi_manifest(&zip_single_entry("readme.txt", b"hi")), None);
        assert_eq!(parse_osgi_manifest(&[1, 2, 3, 4, 5]), None);
    }

    #[test]
    fn rejects_malformed_osgi_version_and_symbolic_name() {
        let bad_version = "Bundle-SymbolicName: a.b\r\nBundle-Version: not.a.version!\r\n";
        assert_eq!(parse_osgi_manifest(&jar_with_manifest(bad_version)), None);
        let bad_name = "Bundle-SymbolicName: bad name\r\nBundle-Version: 1.0.0\r\n";
        assert_eq!(parse_osgi_manifest(&jar_with_manifest(bad_name)), None);
    }

    #[test]
    fn reads_deflated_manifest_entries() {
        // A deflated (method 8) entry exercises the zip crate's inflate path,
        // which the TS hand-rolled reader covered via inflateRawSync.
        let manifest = "Bundle-SymbolicName: deflated.bundle\r\nBundle-Version: 2.0.0\r\n";
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let options: zip::write::FileOptions<'_, ()> = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("META-INF/MANIFEST.MF", options).unwrap();
            std::io::Write::write_all(&mut writer, manifest.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        let jar = buf.into_inner();
        assert_eq!(
            parse_osgi_manifest(&jar),
            Some(OsgiManifest { symbolic_name: "deflated.bundle".into(), version: "2.0.0".into() })
        );
    }
}
