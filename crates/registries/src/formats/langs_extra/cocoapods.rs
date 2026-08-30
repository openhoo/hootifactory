//! CocoaPods registry adapter — port of `packages/registry-cocoapods/src`.
//!
//! Hosts a CDN-style Specs repository: sharded
//! `Specs/<a>/<b>/<c>/<pod>/<version>/<pod>.podspec.json` documents (with
//! `source` rewritten to a hosted `:http` URL) plus the source archive blobs
//! under `/pods/<pod>/<version>/<filename>`. The CDN bootstrap surface the
//! real `Source::CDN` client fetches in `refresh_metadata` is served too:
//! `GET /CocoaPods-version.yml` (`prefix_lengths`), the per-shard
//! `GET /all_pods_versions_<a>_<b>_<c>.txt` version indexes,
//! `GET /deprecated_podspecs.txt`, and the newline `GET /all_pods.txt` listing.
//! Publish is a hootifactory extension: `PUT /:pod` of a `podspec` JSON part +
//! the `source` archive part, which we host and scan ourselves.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use http::{StatusCode, header};
use regex::Regex;
use serde_json::{Map, Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use registry::{
    AssetWriteInput, AuthChallenge, Capabilities, DataError, ErrorEnvelope, ErrorResponseKind,
    ListVersionsOpts, ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, StoredBlob, artifact_permission, basic_auth_challenge,
    json_response_with_etag_and, package_permission, publish_immutable_version_blob_response,
    read_write_permission, registry_error_response_for_kind, registry_error_to_module_response,
    serve_registry_blob, text_response_with_etag,
};

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const YAML_CONTENT_TYPE: &str = "text/yaml; charset=utf-8";
const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Blob/asset kind for stored pod source archives (`COCOAPODS_BLOB_KIND`).
pub const COCOAPODS_BLOB_KIND: &str = "cocoapods_source";

/// The `prefix_lengths` the CDN advertises in `CocoaPods-version.yml`: three
/// single-hex shard levels (`[1, 1, 1]`), matching the 3-level layout
/// [`pod_shard_prefix`] enforces (`COCOAPODS_PREFIX_LENGTHS`).
pub const COCOAPODS_PREFIX_LENGTHS: [u64; 3] = [1, 1, 1];

// ---------------------------------------------------------------------------
// MD5 (RFC 1321) — the Specs shard prefix is `md5(podName)[0..3]`; no md5
// crate is in this crate's dependency set, so the algorithm lives here.
// ---------------------------------------------------------------------------

mod md5 {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    /// Hex-encoded MD5 digest of `data`.
    pub fn hex(data: &[u8]) -> String {
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());

        let mut a0: u32 = 0x67452301;
        let mut b0: u32 = 0xefcdab89;
        let mut c0: u32 = 0x98badcfe;
        let mut d0: u32 = 0x10325476;

        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for (i, word) in m.iter_mut().enumerate() {
                let mut word_bytes = [0u8; 4];
                word_bytes.copy_from_slice(&chunk[i * 4..i * 4 + 4]);
                *word = u32::from_le_bytes(word_bytes);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let f2 = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f2.rotate_left(S[i]));
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }

        let mut out = String::with_capacity(32);
        for word in [a0, b0, c0, d0] {
            for byte in word.to_le_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Validation (port of cocoapods-validation.ts)
// ---------------------------------------------------------------------------

/// Pod names: letters, digits, and `+`/`-`/`_`/`.`. Real pod names routinely
/// contain `+` (e.g. `Artsy+OSSUIFonts`). `/` and `\` are forbidden so a name
/// can never escape its Specs subtree (`isValidPodName`).
pub fn is_valid_pod_name(name: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$"));
    RE.is_match(name)
}

/// Pod versions are permissive: letters, digits, dot, plus, underscore, dash
/// (`isValidPodVersion`).
pub fn is_valid_pod_version(version: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$"));
    RE.is_match(version)
}

/// `PodNameSchema`: 1..=128 chars matching [`is_valid_pod_name`].
pub fn is_valid_pod_name_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && is_valid_pod_name(name)
}

/// `PodVersionSchema`: 1..=128 chars matching [`is_valid_pod_version`].
pub fn is_valid_pod_version_param(version: &str) -> bool {
    !version.is_empty() && version.len() <= 128 && is_valid_pod_version(version)
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The three-level sharded Specs path prefix CocoaPods' CDN uses: the first
/// three hex characters of `md5(podName)` (`podShardPrefix`), so a pod lands
/// at `Specs/<a>/<b>/<c>/<pod>/<version>/<pod>.podspec.json`.
pub fn pod_shard_prefix(pod_name: &str) -> [String; 3] {
    let hex = md5::hex(pod_name.as_bytes());
    [hex[..1].to_string(), hex[1..2].to_string(), hex[2..3].to_string()]
}

/// The sharded Specs directory for a pod, e.g. `Specs/a/7/5/AFNetworking`
/// (`podSpecsDir`).
pub fn pod_specs_dir(pod_name: &str) -> String {
    let [a, b, c] = pod_shard_prefix(pod_name);
    format!("Specs/{a}/{b}/{c}/{pod_name}")
}

/// The CDN shard fragment for a pod: the shard prefix joined with `_`, e.g.
/// `a_7_5` for `AFNetworking` (`podShardFragment`). The client builds
/// `all_pods_versions_<fragment>.txt` from this.
pub fn pod_shard_fragment(pod_name: &str) -> String {
    pod_shard_prefix(pod_name).join("_")
}

/// The per-shard versions index filename a CDN client requests, e.g.
/// `all_pods_versions_a_7_5.txt` (`podShardIndexFilename`).
pub fn pod_shard_index_filename(pod_name: &str) -> String {
    format!("all_pods_versions_{}.txt", pod_shard_fragment(pod_name))
}

/// Parse a `all_pods_versions_<a>_<b>_<c>.txt` shard-index request filename
/// into its three single-hex shard segments, or `None` if it is not a
/// well-formed shard-index filename (`parseShardIndexFilename`).
pub fn parse_shard_index_filename(filename: &str) -> Option<[String; 3]> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        crate::static_regex(r"^all_pods_versions_([0-9a-f])_([0-9a-f])_([0-9a-f])\.txt$")
    });
    let caps = RE.captures(filename)?;
    Some([
        caps.get(1)?.as_str().to_string(),
        caps.get(2)?.as_str().to_string(),
        caps.get(3)?.as_str().to_string(),
    ])
}

/// Whether a pod name lives in the given three-hex CDN shard (`podInShard`).
pub fn pod_in_shard(pod_name: &str, shard: &[String; 3]) -> bool {
    pod_shard_prefix(pod_name) == *shard
}

/// The full Specs path to a pod version's `podspec.json` (`podSpecPath`).
pub fn pod_spec_path(pod_name: &str, version: &str) -> String {
    format!("{}/{}/{pod_name}.podspec.json", pod_specs_dir(pod_name), version)
}

/// The artifact filename CocoaPods clients download (`podArtifactFilename`).
pub fn pod_artifact_filename(pod_name: &str, version: &str) -> String {
    format!("{pod_name}-{version}.tar.gz")
}

/// The publish-side `podspec` document (`PodspecPublish`). CocoaPods podspecs
/// carry arbitrary descriptive fields; the document stays loose but requires
/// `name`/`version` and drops any publisher-supplied `source` (the server
/// rewrites `source` to the hosted download URL, so a publisher must not be
/// able to point clients elsewhere).
#[derive(Clone, Debug, PartialEq)]
pub struct PodspecPublish {
    pub name: String,
    pub version: String,
    /// Every other field of the document (minus `source`).
    pub extra: Map<String, Value>,
}

impl PodspecPublish {
    /// `PodspecPublishSchema.safeParse`: all-or-nothing validation of a parsed
    /// podspec document, with `source` stripped.
    pub fn validate(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        let name = obj.get("name")?.as_str()?;
        if !is_valid_pod_name_param(name) {
            return None;
        }
        let version = obj.get("version")?.as_str()?;
        if !is_valid_pod_version_param(version) {
            return None;
        }
        let mut extra = obj.clone();
        // Never persist a publisher `source`; it is recomputed to the hosted
        // URL on read.
        extra.remove("source");
        Some(Self { name: name.to_string(), version: version.to_string(), extra })
    }

    /// The full podspec document (without `source`).
    pub fn to_value(&self) -> Value {
        let mut obj = self.extra.clone();
        obj.insert("name".to_string(), json!(self.name));
        obj.insert("version".to_string(), json!(self.version));
        Value::Object(obj)
    }
}

/// What we persist per version (`PodVersionMetaSchema`): the publisher's
/// podspec document (with `source` stripped) plus the blob coordinates the
/// download route resolves against.
#[derive(Clone, Debug, PartialEq)]
pub struct PodVersionMeta {
    pub podspec: PodspecPublish,
    /// Canonical `sha256:<64-hex>` blob digest.
    pub blob_digest: String,
    /// Bare 64-hex sha256 of the stored archive.
    pub sha256: String,
    pub filename: String,
}

/// `parsePodVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_pod_version_meta(value: &Value) -> Option<PodVersionMeta> {
    let obj = value.as_object()?;
    let podspec = PodspecPublish::validate(obj.get("podspec")?)?;
    let blob_digest = obj.get("blobDigest")?.as_str()?;
    if !is_valid_digest(blob_digest) {
        return None;
    }
    let sha256 = obj.get("sha256")?.as_str()?;
    if !bare_sha256_hex(sha256) {
        return None;
    }
    let filename = obj.get("filename")?.as_str()?;
    if filename.is_empty() || filename.len() > 512 {
        return None;
    }
    Some(PodVersionMeta {
        podspec,
        blob_digest: blob_digest.to_string(),
        sha256: sha256.to_string(),
        filename: filename.to_string(),
    })
}

/// Persist the podspec document (without computed source) alongside blob
/// coordinates (`buildPodVersionMeta`).
pub fn build_pod_version_meta(
    podspec: &PodspecPublish,
    digest: &str,
    sha256: &str,
    filename: &str,
) -> Value {
    json!({
        "podspec": podspec.to_value(),
        "blobDigest": digest,
        "sha256": sha256,
        "filename": filename,
    })
}

/// The served `<pod>.podspec.json` body: the stored podspec document with its
/// `source` rewritten to the hosted `:http` download URL plus the integrity
/// `:sha256` of the stored archive (`buildServedPodspec`; CocoaPods verifies
/// the hosted blob).
pub fn build_served_podspec(meta: &PodVersionMeta, download_url: &str) -> Value {
    let mut obj = meta.podspec.extra.clone();
    obj.insert("name".to_string(), json!(meta.podspec.name));
    obj.insert("version".to_string(), json!(meta.podspec.version));
    obj.insert("source".to_string(), json!({ "http": download_url, "sha256": meta.sha256 }));
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// Publish parsing (port of cocoapods-publish.ts)
// ---------------------------------------------------------------------------

/// Parse failure carrying the exact TS error text + status
/// (`CocoapodsPublishError`).
#[derive(Debug)]
pub struct CocoapodsPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// A validated publish plan (`CocoapodsPublishPlan`).
#[derive(Debug)]
pub struct CocoapodsPublishPlan {
    pub podspec: PodspecPublish,
    pub artifact: Bytes,
}

static MULTIPART_CT_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"(?i)^\s*multipart/form-data\s*(?:;|$)"));

static BOUNDARY_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r#"(?i)(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))"#));

/// TS builds the disposition regex per param (`new RegExp(...${param}=...)`),
/// so a search for `name` never matches inside `filename=` (and vice versa);
/// two param-specific statics replicate that exactly.
static DISPOSITION_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r#"(?i)(?:^|;)\s*name=(?:"([^"]*)"|([^;]+))"#));

static DISPOSITION_FILENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r#"(?i)(?:^|;)\s*filename=(?:"([^"]*)"|([^;]+))"#));

fn disposition_re(param: &str) -> &'static Regex {
    if param.eq_ignore_ascii_case("name") { &DISPOSITION_NAME_RE } else { &DISPOSITION_FILENAME_RE }
}

/// `MultipartContentTypeSchema`: at most 512 chars, `multipart/form-data`
/// (optionally with parameters), and a parseable boundary.
fn is_multipart_content_type(content_type: &str) -> bool {
    content_type.len() <= 512
        && MULTIPART_CT_RE.is_match(content_type)
        && multipart_boundary(content_type).is_some()
}

/// Extract the boundary from a `multipart/form-data` content-type header
/// (`multipartBoundary`): a quoted or bare token after `boundary=`.
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    let caps = BOUNDARY_RE.captures(content_type)?;
    if let Some(quoted) = caps.get(1) {
        return Some(quoted.as_str().to_string());
    }
    Some(caps.get(2)?.as_str().trim().to_string())
}

/// One named part of a multipart/form-data body (`MultipartPart`).
#[derive(Debug)]
pub struct MultipartPart<'a> {
    pub name: Option<String>,
    pub filename: Option<String>,
    pub data: &'a [u8],
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|window| window == needle).map(|at| at + from)
}

/// Split a multipart/form-data body into its named parts
/// (`parseMultipartParts`), a byte-faithful port of the TS scanner.
pub fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Vec<MultipartPart<'a>> {
    const CRLF: &[u8] = b"\r\n";
    const HEADER_END: &[u8] = b"\r\n\r\n";
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();

    let mut parts = Vec::new();
    let mut cursor = find_bytes(body, &marker, 0);
    while let Some(start) = cursor {
        let mut at = start + marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(at) == Some(&45) && body.get(at + 1) == Some(&45) {
            break;
        }
        if find_bytes(body, CRLF, at) != Some(at) {
            break;
        }
        at += CRLF.len();

        let Some(header_end) = find_bytes(body, HEADER_END, at) else {
            break;
        };
        let headers = String::from_utf8_lossy(&body[at..header_end]);
        let data_start = header_end + HEADER_END.len();
        let Some(next) = find_bytes(body, &delimiter, data_start) else {
            break;
        };

        parts.push(MultipartPart {
            name: header_field_param(&headers, "name"),
            filename: header_field_param(&headers, "filename"),
            data: &body[data_start..next],
        });
        cursor = Some(next + CRLF.len());
    }
    parts
}

/// Read a `content-disposition` field parameter (`headerFieldParam`).
fn header_field_param(headers: &str, param: &str) -> Option<String> {
    const PREFIX: &str = "content-disposition:";
    let re = disposition_re(param);
    for line in headers.split("\r\n") {
        if line.len() < PREFIX.len() || !line[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            continue;
        }
        let Some(caps) = re.captures(line) else {
            continue;
        };
        if let Some(quoted) = caps.get(1) {
            return Some(quoted.as_str().to_string());
        }
        if let Some(bare) = caps.get(2) {
            return Some(bare.as_str().trim().to_string());
        }
    }
    None
}

/// Parse the `PUT /:pod` publish (`parseCocoapodsPublishRequest`):
/// multipart/form-data with a `podspec` (JSON) part and a `source` (source
/// archive blob) part. The podspec's `name` must match the `:pod` path
/// segment so a publisher cannot store a spec under someone else's pod.
pub fn parse_cocoapods_publish_request(
    pod_name: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<CocoapodsPublishPlan, CocoapodsPublishError> {
    let fail = |error: &str, status: StatusCode| CocoapodsPublishError {
        error: error.to_string(),
        status,
    };
    let content_type = content_type.unwrap_or("");
    if !is_multipart_content_type(content_type) {
        return Err(fail("expected multipart/form-data body", StatusCode::BAD_REQUEST));
    }
    let Some(boundary) = multipart_boundary(content_type) else {
        return Err(fail("expected multipart/form-data body", StatusCode::BAD_REQUEST));
    };

    let parts = parse_multipart_parts(&boundary, body);

    let Some(podspec_part) = parts.iter().find(|part| part.name.as_deref() == Some("podspec"))
    else {
        return Err(fail("missing 'podspec' part", StatusCode::BAD_REQUEST));
    };
    let Some(source_part) = parts.iter().find(|part| part.name.as_deref() == Some("source")) else {
        return Err(fail("missing 'source' part", StatusCode::BAD_REQUEST));
    };
    if source_part.data.is_empty() {
        return Err(fail("'source' part is empty", StatusCode::BAD_REQUEST));
    }

    let podspec_json: Value = match serde_json::from_slice(podspec_part.data) {
        Ok(value) => value,
        Err(_) => return Err(fail("'podspec' part is not valid JSON", StatusCode::BAD_REQUEST)),
    };

    let Some(podspec) = PodspecPublish::validate(&podspec_json) else {
        return Err(fail("invalid podspec", StatusCode::BAD_REQUEST));
    };
    if podspec.name != pod_name {
        return Err(fail("podspec name does not match the request path", StatusCode::BAD_REQUEST));
    }

    Ok(CocoapodsPublishPlan { podspec, artifact: Bytes::copy_from_slice(source_part.data) })
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of cocoapods-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Stable blob-ref scope for a published pod source archive
/// (`cocoapodsBlobScope`).
pub fn cocoapods_blob_scope(pod: &str, version: &str, filename: &str) -> String {
    format!("{pod}@{version}/{filename}")
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    res
}

/// Handle `PUT /:pod` (`handleCocoapodsPublish`): parse the multipart body,
/// store the source archive immutably and commit the version.
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_cocoapods_publish(
    pod: &str,
    req: RegistryRequest,
    ctx: &RequestCtx,
) -> RegistryResponse {
    // Read past the cap so an oversized body is detected locally (413) rather
    // than surfacing as a transport error, matching the platform body limit.
    let max_upload_bytes = ctx.limits.max_upload_bytes;
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = match axum::body::to_bytes(req.into_body(), (max_upload_bytes + 1) as usize).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return json_status(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "request body too large" }),
            );
        }
    };
    let plan = match parse_cocoapods_publish_request(pod, content_type.as_deref(), &body) {
        Ok(plan) => plan,
        Err(err) => return json_status(err.status, json!({ "error": err.error })),
    };

    let version = plan.podspec.version.clone();
    let filename = pod_artifact_filename(pod, &version);
    let scope = cocoapods_blob_scope(pod, &version, &filename);

    let conflict_ctx = ctx.clone();
    let conflict_version = version.clone();

    let meta_podspec = plan.podspec.clone();
    let meta_filename = filename.clone();
    let asset_scope = scope.clone();
    let asset_filename = filename.clone();
    let asset_pod = pod.to_string();
    let asset_version = version.clone();
    let size_bytes = plan.artifact.len() as i64;

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: pod.to_string(), namespace: None },
        version: version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.artifact.clone(),
            media_type: Some("application/gzip".to_string()),
            kind: COCOAPODS_BLOB_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: COCOAPODS_BLOB_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &StoredBlob| {
            build_pod_version_meta(
                &meta_podspec,
                &stored.digest,
                &digest_bare_hex(&stored.digest),
                &meta_filename,
            )
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(pod.to_string()),
            version: Some(version.clone()),
            media_type: Some("application/gzip".to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &StoredBlob| {
            Some(AssetWriteInput {
                role: COCOAPODS_BLOB_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(asset_filename.clone()),
                media_type: Some("application/gzip".to_string()),
                size_bytes: None,
                metadata: Some(json!({
                    "pod": asset_pod,
                    "version": asset_version,
                    "sha256": digest_bare_hex(&stored.digest),
                })),
            })
        })),
        // Pod source archives are immutable: a re-publish of an existing
        // version conflicts.
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(
                async move { ctx.data.version_exists(&handle, &version).await.unwrap_or(false) },
            )
        })),
    };

    let success_pod = pod.to_string();
    let success_version = version.clone();
    publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            let body = json!({ "ok": true, "pod": success_pod, "version": success_version });
            Box::pin(async move { json_status(StatusCode::CREATED, body) })
                as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        Some(Arc::new(|_pkg: &PackageRow| {
            Box::pin(async move {
                json_status(StatusCode::CONFLICT, json!({ "error": "version already exists" }))
            }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
    .unwrap_or_else(|err| registry_error_to_module_response(ErrorResponseKind::SingleError, &err))
}

// ---------------------------------------------------------------------------
// Adapter (port of cocoapods-adapter.ts)
// ---------------------------------------------------------------------------

/// The CocoaPods registry plugin (`CocoapodsAdapter` /
/// `cocoapodsRegistryPlugin`).
#[derive(Debug, Default)]
pub struct CocoapodsAdapter;

const POD_NAME_INVALID_MESSAGE: &str = "invalid pod name";
const POD_VERSION_INVALID_MESSAGE: &str = "invalid pod version";
const NOT_FOUND_MESSAGE: &str = "not found";

/// A live pod and its parseable versions, sorted oldest-first
/// (`PodVersions`).
struct PodVersions {
    name: String,
    versions: Vec<String>,
}

fn param_error(code: RegistryErrorCode, message: &str) -> RegistryError {
    RegistryError {
        status: StatusCode::BAD_REQUEST,
        code,
        message: message.to_string(),
        detail: None,
    }
}

/// `Errors.notFound()`: a 404 in the module's `singleError` envelope.
fn not_found() -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, NOT_FOUND_MESSAGE),
    )
}

fn err_response(err: &RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, err)
}

fn json_body_response(req_headers: &http::HeaderMap, body: Value) -> RegistryResponse {
    json_response_with_etag_and(req_headers, &body, &[("content-type", JSON_CONTENT_TYPE)])
}

fn text_body_response(
    req_headers: &http::HeaderMap,
    body: &str,
    content_type: &str,
) -> RegistryResponse {
    text_response_with_etag(req_headers, body, &[("content-type", content_type)])
}

/// Decomposed `Specs/<a>/<b>/<c>/<pod>/<version>/<pod>.podspec.json` request
/// path (`SpecsPathParts`).
///
/// Parse the sharded Specs path tail (everything after `/Specs/`). The shard
/// prefix must be the canonical `md5(pod)[0..2]` and the trailing filename
/// must be `<pod>.podspec.json`, so a request cannot read a podspec from a
/// mis-sharded path (`parseSpecsTail`).
fn parse_specs_tail(tail: &str) -> Option<(String, String)> {
    let segments: Vec<&str> = tail.split('/').collect();
    if segments.len() != 6 {
        return None;
    }
    let (a, b, c, pod, version, filename) =
        (segments[0], segments[1], segments[2], segments[3], segments[4], segments[5]);
    if !is_valid_pod_name_param(pod) || !is_valid_pod_version_param(version) {
        return None;
    }
    let [ea, eb, ec] = pod_shard_prefix(pod);
    if a != ea || b != eb || c != ec {
        return None;
    }
    if filename != format!("{pod}.podspec.json") {
        return None;
    }
    Some((pod.to_string(), version.to_string()))
}

impl CocoapodsAdapter {
    fn base_url(ctx: &RequestCtx) -> String {
        format!("{}/{}", ctx.base_url, ctx.repo.mount_path)
    }

    /// Absolute hosted download URL for a pod version's source archive
    /// (`downloadUrl`).
    fn download_url(ctx: &RequestCtx, pod: &str, version: &str) -> String {
        const PATH_SEGMENT_ENCODE: &percent_encoding::AsciiSet =
            &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
        let filename = pod_artifact_filename(pod, version);
        let enc = |value: &str| {
            percent_encoding::utf8_percent_encode(value, PATH_SEGMENT_ENCODE).to_string()
        };
        format!("{}/pods/{}/{}/{}", Self::base_url(ctx), enc(pod), enc(version), enc(&filename))
    }

    /// Enumerate every live pod and its parseable versions, oldest-first, in
    /// deterministic alphabetical pod order so generated indexes (and their
    /// ETags) are stable. Pods with no parseable version are omitted
    /// (`listPodVersions`).
    async fn list_pod_versions(&self, ctx: &RequestCtx) -> Result<Vec<PodVersions>, DataError> {
        let names = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
        let mut names: Vec<String> = names.into_iter().map(|n| n.name).collect();
        // Codepoint ordering (not locale-sensitive `localeCompare`) so the
        // generated index documents — and the ETags derived from them — are
        // stable, matching the homebrew reference comparator.
        names.sort();
        let mut out = Vec::new();
        for name in names {
            let Some(pkg) =
                ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
            else {
                continue;
            };
            let mut versions = Vec::new();
            for row in ctx
                .data
                .list_live_versions(
                    &PackageHandle::from(&pkg),
                    ListVersionsOpts { order_created_desc: false, limit: None },
                )
                .await?
            {
                if parse_pod_version_meta(&row.metadata).is_some() {
                    versions.push(row.version);
                }
            }
            if !versions.is_empty() {
                out.push(PodVersions { name, versions });
            }
        }
        Ok(out)
    }

    /// `GET /CocoaPods-version.yml` — the CDN bootstrap document the
    /// `Source::CDN` client fetches FIRST in `refresh_metadata`. It advertises
    /// `prefix_lengths`, which drives the shard fragment the client computes
    /// for every subsequent index and podspec URL (`cdnVersion`).
    fn cdn_version(&self, req: RegistryRequest) -> RegistryResponse {
        let [a, b, c] = COCOAPODS_PREFIX_LENGTHS;
        // Hand-rolled YAML (no YAML dependency in this package); a flow-style
        // sequence and scalar string values are all the client parses here.
        // `min`/`last` only feed the client's "newer CocoaPods available"
        // notice; `prefix_lengths` drives sharding.
        let body =
            format!("---\nmin: \"1.0.0\"\nlast: \"1.0.0\"\nprefix_lengths: [{a}, {b}, {c}]\n");
        text_body_response(req.headers(), &body, YAML_CONTENT_TYPE)
    }

    /// `GET /deprecated_podspecs.txt` — fetched during `refresh_metadata`. A
    /// hosting registry deprecates nothing, so this is a deterministic empty
    /// 200 (strict/older clients treat a non-200 here as a failure rather
    /// than fall through to the `/:pod` matcher) (`deprecated`).
    fn deprecated(&self, req: RegistryRequest) -> RegistryResponse {
        text_body_response(req.headers(), "", TEXT_CONTENT_TYPE)
    }

    /// `GET /all_pods.txt` — the newline-delimited pod listing the CDN
    /// exposes (alphabetical, one pod name per line). This is the real CDN
    /// index file (vs. the bespoke `all_pods.json`) (`allPodsText`).
    async fn all_pods_text(&self, req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
        match self.list_pod_versions(ctx).await {
            Ok(pods) => {
                let body = pods.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join("\n");
                text_body_response(req.headers(), &body, TEXT_CONTENT_TYPE)
            }
            Err(err) => err_response(&err),
        }
    }

    /// `GET /all_pods_versions_<a>_<b>_<c>.txt` — the per-shard version index
    /// the CDN client reads to resolve which versions of a pod exist. One
    /// line per pod in the `md5(name)` shard:
    /// `<podName>/<version1>/<version2>/...` (name first, then every live
    /// version) (`shardIndex`).
    async fn shard_index(
        &self,
        shard_file: &str,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some(shard) = parse_shard_index_filename(shard_file) else {
            // Any single segment reaches here; only a well-formed shard
            // filename resolves.
            return not_found();
        };
        let pods = match self.list_pod_versions(ctx).await {
            Ok(pods) => pods,
            Err(err) => return err_response(&err),
        };
        let lines = pods
            .iter()
            .filter(|p| pod_in_shard(&p.name, &shard))
            .map(|p| {
                let mut parts = vec![p.name.clone()];
                parts.extend(p.versions.iter().cloned());
                parts.join("/")
            })
            .collect::<Vec<_>>();
        text_body_response(req.headers(), &lines.join("\n"), TEXT_CONTENT_TYPE)
    }

    /// `GET /all_pods.json` — `{ <pod>: [<version>, ...] }` over live packages
    /// and their published versions. This is a hootifactory/UI convenience
    /// listing, not a route the CocoaPods CDN client requests (`index`).
    async fn index(&self, req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
        match self.list_pod_versions(ctx).await {
            Ok(pods) => {
                let mut index = Map::new();
                for pod in pods {
                    index.insert(pod.name, json!(pod.versions));
                }
                json_body_response(req.headers(), Value::Object(index))
            }
            Err(err) => err_response(&err),
        }
    }

    /// `GET /Specs/<a>/<b>/<c>/<pod>/<version>/<pod>.podspec.json` — the
    /// stored podspec with `source` rewritten to the hosted download URL
    /// (`podspec`).
    async fn podspec(
        &self,
        tail: &str,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some((pod, version)) = parse_specs_tail(tail) else {
            // A malformed or mis-sharded Specs path resolves to no pod, so
            // 404 like the CDN.
            return not_found();
        };
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &pod).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return err_response(&err),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await {
            Ok(row) => row,
            Err(err) => return err_response(&err),
        };
        let Some(meta) = row.as_ref().and_then(|row| parse_pod_version_meta(&row.metadata)) else {
            return not_found();
        };
        let served = build_served_podspec(&meta, &Self::download_url(ctx, &pod, &version));
        json_body_response(req.headers(), served)
    }

    /// `GET /pods/<pod>/<version>/<filename>` — serve the hosted source
    /// archive blob (`download`).
    async fn download(
        &self,
        pod: &str,
        version: &str,
        filename_raw: &str,
        _req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, pod).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return err_response(&err),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await {
            Ok(row) => row,
            Err(err) => return err_response(&err),
        };
        let Some(meta) = row.as_ref().and_then(|row| parse_pod_version_meta(&row.metadata)) else {
            return not_found();
        };
        // The requested filename must match the canonical artifact this
        // version stored.
        if meta.filename != filename_raw {
            return not_found();
        }
        match serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest.clone(),
                kind: COCOAPODS_BLOB_KIND.to_string(),
                scope: cocoapods_blob_scope(pod, version, &meta.filename),
                content_type: "application/gzip".to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => err_response(&err),
        }
    }

    /// `PUT /:pod` — the hootifactory publish extension (`publish`).
    async fn publish(&self, pod: &str, req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
        handle_cocoapods_publish(pod, req, ctx).await
    }

    fn required_permission_for(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        // Direct resolution of the TS `byParams([artifactRule(filename),
        // packageRule(tail), packageRule(pod)])` chain: the artifact rule
        // wins when the filename param joins a valid pod/version pair, else
        // the Specs-tail rule, else the bare pod rule, else the bare
        // read/write permission. Action always derives from the method.
        let action = read_write_permission(method).action;
        if let Some(filename) = m.param("filename")
            && let (Some(pod), Some(version)) = (m.param("pod"), m.param("version"))
            && !pod.is_empty()
            && is_valid_pod_name_param(pod)
        {
            return artifact_permission(
                action,
                &cocoapods_blob_scope(pod, version, filename),
                None,
                Some(pod),
            );
        }
        if let Some(tail) = m.param("tail")
            && let Some((pod, _version)) = parse_specs_tail(tail)
        {
            return package_permission(action, &pod, None);
        }
        if let Some(pod) = m.param("pod")
            && is_valid_pod_name_param(pod)
        {
            return package_permission(action, pod, None);
        }
        read_write_permission(method)
    }
}

/// Validate route params against their schemas (TS `.params({...})`
/// validation runs before permission resolution and fails with the module's
/// envelope).
fn validate_route_params(m: &RouteMatch) -> Result<(), RegistryError> {
    if let Some(pod) = m.param("pod")
        && !is_valid_pod_name_param(pod)
    {
        return Err(param_error(RegistryErrorCode::NameInvalid, POD_NAME_INVALID_MESSAGE));
    }
    if let Some(version) = m.param("version")
        && !is_valid_pod_version_param(version)
    {
        return Err(param_error(RegistryErrorCode::ManifestInvalid, POD_VERSION_INVALID_MESSAGE));
    }
    Ok(())
}

#[async_trait::async_trait]
impl RegistryPlugin for CocoapodsAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "cocoapods",
            display_name: "CocoaPods",
            mount_segment: "cocoapods",
            aliases: &[],
            capabilities: Capabilities {
                content_addressable: false,
                resumable_uploads: false,
                proxyable: false,
                // Only `virtualizable`: no proxyIngest/upstream mirror is
                // implemented.
                virtualizable: true,
            },
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &[JSON_CONTENT_TYPE, TEXT_CONTENT_TYPE, YAML_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal/static routes first so they cannot be shadowed by the
            // single-segment `/:shardFile` (GET) or `/:pod` (PUT) routes.
            RouteEntry::new(Method::GET, "/CocoaPods-version.yml", "cdnVersion"),
            RouteEntry::new(Method::GET, "/deprecated_podspecs.txt", "deprecated"),
            RouteEntry::new(Method::GET, "/all_pods.txt", "allPodsText"),
            RouteEntry::new(Method::GET, "/all_pods.json", "index"),
            RouteEntry::new(Method::GET, "/Specs/:tail+", "podspec"),
            RouteEntry::new(Method::GET, "/pods/:pod/:version/:filename", "download"),
            // Per-shard versions index `all_pods_versions_<a>_<b>_<c>.txt`.
            RouteEntry::new(Method::GET, "/:shardFile", "shardIndex"),
            RouteEntry::new(Method::PUT, "/:pod", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        validate_route_params(m)?;
        Ok(self.required_permission_for(method, m))
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let params = |key: &str| m.param(key).map(str::to_string);
        match m.entry.handler_id {
            "cdnVersion" => self.cdn_version(req),
            "deprecated" => self.deprecated(req),
            "allPodsText" => self.all_pods_text(req, &ctx).await,
            "index" => self.index(req, &ctx).await,
            "podspec" => self.podspec(&params("tail").unwrap_or_default(), req, &ctx).await,
            "download" => {
                self.download(
                    &params("pod").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    &params("filename").unwrap_or_default(),
                    req,
                    &ctx,
                )
                .await
            }
            "shardIndex" => {
                self.shard_index(&params("shardFile").unwrap_or_default(), req, &ctx).await
            }
            "publish" => self.publish(&params("pod").unwrap_or_default(), req, &ctx).await,
            other => not_found_with_message(&format!("no handler for {other}")),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`: plain Basic challenge on 401/403.
        Some(basic_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            // TS `defaultOsvEcosystem: undefined`.
            default_osv_ecosystem: None,
            dependency_graph: None,
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("blobDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }

    // No metadata merge hooks, search, virtual_search, proxy_ingest, usage
    // snippets, or app routes: TS declares none for cocoapods, so the trait
    // defaults apply.
}

fn not_found_with_message(message: &str) -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, message),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // ---- validation ----

    #[test]
    fn pod_names_accept_documented_charset_and_reject_others() {
        assert!(is_valid_pod_name("AFNetworking"));
        assert!(is_valid_pod_name("Artsy+OSSUIFonts"));
        assert!(is_valid_pod_name("my.pod_name-1"));
        assert!(!is_valid_pod_name("bad/name"));
        assert!(!is_valid_pod_name("../escape"));
        assert!(!is_valid_pod_name("bad name"));
        assert!(!is_valid_pod_name(""));
    }

    #[test]
    fn pod_versions_are_permissive_but_reject_pathy_input() {
        assert!(is_valid_pod_version("1.2.3"));
        assert!(is_valid_pod_version("2.0.0-beta.1"));
        assert!(!is_valid_pod_version("1/2"));
        assert!(!is_valid_pod_version("1 2"));
    }

    // ---- Specs sharding ----

    #[test]
    fn shard_prefix_derives_from_md5_of_pod_name() {
        // md5("AFNetworking") = a75d452377f3996bdc4b623a5df25820 -> a/7/5
        assert_eq!(pod_shard_prefix("AFNetworking"), ["a", "7", "5"]);
        // md5("Artsy+OSSUIFonts") = f8f51ec3506b845f565a0d64984bcdc6 -> f/8/f
        assert_eq!(pod_shard_prefix("Artsy+OSSUIFonts"), ["f", "8", "f"]);
        // md5("demo") = fe01ce2a7fbac8fafaed7c982a04e229 -> f/e/0
        assert_eq!(pod_shard_prefix("demo"), ["f", "e", "0"]);
    }

    #[test]
    fn builds_sharded_specs_directory_and_podspec_path() {
        assert_eq!(pod_specs_dir("AFNetworking"), "Specs/a/7/5/AFNetworking");
        assert_eq!(
            pod_spec_path("AFNetworking", "4.0.1"),
            "Specs/a/7/5/AFNetworking/4.0.1/AFNetworking.podspec.json"
        );
        assert_eq!(pod_spec_path("demo", "1.2.3"), "Specs/f/e/0/demo/1.2.3/demo.podspec.json");
    }

    #[test]
    fn builds_canonical_source_archive_filename() {
        assert_eq!(pod_artifact_filename("demo", "1.2.3"), "demo-1.2.3.tar.gz");
    }

    // ---- CDN shard index ----

    #[test]
    fn advertises_three_level_single_hex_prefix_layout() {
        assert_eq!(COCOAPODS_PREFIX_LENGTHS, [1, 1, 1]);
    }

    #[test]
    fn derives_underscore_fragment_and_index_filename() {
        assert_eq!(pod_shard_fragment("AFNetworking"), "a_7_5");
        assert_eq!(pod_shard_fragment("demo"), "f_e_0");
        assert_eq!(pod_shard_index_filename("AFNetworking"), "all_pods_versions_a_7_5.txt");
        assert_eq!(pod_shard_index_filename("demo"), "all_pods_versions_f_e_0.txt");
    }

    #[test]
    fn parses_well_formed_shard_filenames_and_rejects_others() {
        assert_eq!(
            parse_shard_index_filename("all_pods_versions_f_e_0.txt"),
            Some(["f".to_string(), "e".to_string(), "0".to_string()])
        );
        assert_eq!(
            parse_shard_index_filename("all_pods_versions_a_7_5.txt"),
            Some(["a".to_string(), "7".to_string(), "5".to_string()])
        );
        // Non-hex, wrong segment count, missing suffix, or unrelated names
        // are not shards.
        assert_eq!(parse_shard_index_filename("all_pods_versions_g_e_0.txt"), None);
        assert_eq!(parse_shard_index_filename("all_pods_versions_f_e.txt"), None);
        assert_eq!(parse_shard_index_filename("all_pods_versions_f_e_0"), None);
        assert_eq!(parse_shard_index_filename("all_pods.txt"), None);
        assert_eq!(parse_shard_index_filename("CocoaPods-version.yml"), None);
    }

    #[test]
    fn pod_in_shard_matches_only_its_own_shard() {
        let own = ["f".to_string(), "e".to_string(), "0".to_string()];
        let other = ["a".to_string(), "7".to_string(), "5".to_string()];
        assert!(pod_in_shard("demo", &own));
        assert!(!pod_in_shard("demo", &other));
        // The shard a pod reports is the one its index filename encodes.
        let shard = parse_shard_index_filename(&pod_shard_index_filename("AFNetworking")).unwrap();
        assert!(pod_in_shard("AFNetworking", &shard));
    }

    // ---- podspec publish schema ----

    #[test]
    fn podspec_requires_name_and_version_and_strips_source() {
        assert!(PodspecPublish::validate(&json!({ "name": "demo", "version": "1.0.0" })).is_some());
        assert!(PodspecPublish::validate(&json!({ "version": "1.0.0" })).is_none());
        assert!(PodspecPublish::validate(&json!({ "name": "demo" })).is_none());

        // A publisher `source` must never survive parsing — the server
        // rewrites it to the hosted URL on read, so persisting an attacker
        // URL would let clients bypass the hosted/scanned archive.
        let parsed = PodspecPublish::validate(&json!({
            "name": "demo",
            "version": "1.0.0",
            "summary": "a demo pod",
            "source": { "git": "https://evil.example/repo.git", "tag": "1.0.0" },
        }))
        .unwrap();
        assert_eq!(
            parsed.to_value(),
            json!({ "name": "demo", "version": "1.0.0", "summary": "a demo pod" })
        );
    }

    // ---- version metadata ----

    fn demo_meta() -> Value {
        let podspec = PodspecPublish::validate(&json!({
            "name": "demo",
            "version": "1.2.3",
            "summary": "a demo pod",
            "homepage": "https://example.test",
            "license": "MIT",
        }))
        .unwrap();
        build_pod_version_meta(&podspec, DIGEST, HEX, "demo-1.2.3.tar.gz")
    }

    #[test]
    fn build_pod_version_meta_persists_podspec_and_blob_coordinates_without_source() {
        let meta = demo_meta();
        assert_eq!(meta["blobDigest"], json!(DIGEST));
        assert_eq!(meta["sha256"], json!(HEX));
        assert_eq!(meta["filename"], json!("demo-1.2.3.tar.gz"));
        assert!(meta["podspec"].get("source").is_none());
        assert!(parse_pod_version_meta(&meta).is_some());
    }

    #[test]
    fn build_served_podspec_rewrites_source_to_hosted_http_url_and_sha256() {
        let meta = parse_pod_version_meta(&demo_meta()).unwrap();
        let served = build_served_podspec(
            &meta,
            "https://reg.test/cocoapods/private/pods/demo/1.2.3/demo-1.2.3.tar.gz",
        );
        assert_eq!(
            served,
            json!({
                "name": "demo",
                "version": "1.2.3",
                "summary": "a demo pod",
                "homepage": "https://example.test",
                "license": "MIT",
                "source": {
                    "http": "https://reg.test/cocoapods/private/pods/demo/1.2.3/demo-1.2.3.tar.gz",
                    "sha256": HEX,
                },
            })
        );
    }

    #[test]
    fn parse_pod_version_meta_rejects_malformed_metadata() {
        assert!(parse_pod_version_meta(&Value::Null).is_none());
        assert!(
            parse_pod_version_meta(&json!({ "podspec": { "name": "demo", "version": "1.0.0" } }))
                .is_none()
        );
        assert!(
            parse_pod_version_meta(&json!({
                "podspec": { "name": "demo", "version": "1.0.0" },
                "blobDigest": "nope",
                "sha256": HEX,
                "filename": "a.tar.gz",
            }))
            .is_none()
        );
    }

    // ---- multipart parsing ----

    #[test]
    fn extracts_boundary_from_content_type_header() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=abc123"),
            Some("abc123".to_string())
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"quoted-b\""),
            Some("quoted-b".to_string())
        );
        assert_eq!(multipart_boundary("application/json"), None);
    }

    struct MultipartField {
        name: &'static str,
        filename: Option<&'static str>,
        data: Vec<u8>,
    }

    fn build_multipart_body(boundary: &str, fields: &[MultipartField]) -> Vec<u8> {
        let mut out = Vec::new();
        for field in fields {
            let disposition = match field.filename {
                Some(filename) => format!(
                    "Content-Disposition: form-data; name=\"{}\"; filename=\"{filename}\"",
                    field.name
                ),
                None => format!("Content-Disposition: form-data; name=\"{}\"", field.name),
            };
            out.extend_from_slice(format!("--{boundary}\r\n{disposition}\r\n\r\n").as_bytes());
            out.extend_from_slice(&field.data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    #[test]
    fn splits_body_into_named_parts_with_filenames() {
        let boundary = "BOUND";
        let body = build_multipart_body(
            boundary,
            &[
                MultipartField {
                    name: "podspec",
                    filename: None,
                    data: br#"{"name":"demo","version":"1.0.0"}"#.to_vec(),
                },
                MultipartField {
                    name: "source",
                    filename: Some("demo-1.0.0.tar.gz"),
                    data: vec![1, 2, 3, 4],
                },
            ],
        );
        let parts = parse_multipart_parts(boundary, &body);
        let names: Vec<Option<String>> = parts.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec![Some("podspec".to_string()), Some("source".to_string())]);
        assert_eq!(parts[1].filename.as_deref(), Some("demo-1.0.0.tar.gz"));
        assert_eq!(parts[1].data, &[1, 2, 3, 4]);
        assert_eq!(parts[0].data, &br#"{"name":"demo","version":"1.0.0"}"#[..]);
    }

    // ---- publish parsing ----

    fn multipart_publish_body() -> Vec<u8> {
        build_multipart_body(
            "BOUND",
            &[
                MultipartField {
                    name: "podspec",
                    filename: None,
                    data: br#"{"name":"demo","version":"1.2.3","summary":"a demo pod"}"#.to_vec(),
                },
                MultipartField {
                    name: "source",
                    filename: Some("demo-1.2.3.tar.gz"),
                    data: vec![9, 8, 7],
                },
            ],
        )
    }

    #[test]
    fn publish_parse_rejects_non_multipart_content_type() {
        let err =
            parse_cocoapods_publish_request("demo", Some("application/json"), &[]).unwrap_err();
        assert_eq!(err.error, "expected multipart/form-data body");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn publish_parse_requires_podspec_and_source_parts() {
        let ct = "multipart/form-data; boundary=BOUND";
        let err = parse_cocoapods_publish_request("demo", Some(ct), &[]).unwrap_err();
        assert_eq!(err.error, "missing 'podspec' part");

        let podspec_only = build_multipart_body(
            "BOUND",
            &[MultipartField {
                name: "podspec",
                filename: None,
                data: br#"{"name":"demo","version":"1.0.0"}"#.to_vec(),
            }],
        );
        let err = parse_cocoapods_publish_request("demo", Some(ct), &podspec_only).unwrap_err();
        assert_eq!(err.error, "missing 'source' part");

        let empty_source = build_multipart_body(
            "BOUND",
            &[
                MultipartField {
                    name: "podspec",
                    filename: None,
                    data: br#"{"name":"demo","version":"1.0.0"}"#.to_vec(),
                },
                MultipartField { name: "source", filename: None, data: Vec::new() },
            ],
        );
        let err = parse_cocoapods_publish_request("demo", Some(ct), &empty_source).unwrap_err();
        assert_eq!(err.error, "'source' part is empty");
    }

    #[test]
    fn publish_parse_rejects_invalid_json_and_invalid_podspec() {
        let ct = "multipart/form-data; boundary=BOUND";
        let bad_json = build_multipart_body(
            "BOUND",
            &[
                MultipartField { name: "podspec", filename: None, data: b"not json".to_vec() },
                MultipartField { name: "source", filename: None, data: vec![1] },
            ],
        );
        let err = parse_cocoapods_publish_request("demo", Some(ct), &bad_json).unwrap_err();
        assert_eq!(err.error, "'podspec' part is not valid JSON");

        let bad_spec = build_multipart_body(
            "BOUND",
            &[
                MultipartField {
                    name: "podspec",
                    filename: None,
                    data: br#"{"name":"demo"}"#.to_vec(),
                },
                MultipartField { name: "source", filename: None, data: vec![1] },
            ],
        );
        let err = parse_cocoapods_publish_request("demo", Some(ct), &bad_spec).unwrap_err();
        assert_eq!(err.error, "invalid podspec");
    }

    #[test]
    fn publish_parse_requires_podspec_name_to_match_path() {
        let ct = "multipart/form-data; boundary=BOUND";
        let err = parse_cocoapods_publish_request("other", Some(ct), &multipart_publish_body())
            .unwrap_err();
        assert_eq!(err.error, "podspec name does not match the request path");
    }

    #[test]
    fn publish_parse_returns_podspec_and_artifact() {
        let ct = "multipart/form-data; boundary=BOUND";
        let plan =
            parse_cocoapods_publish_request("demo", Some(ct), &multipart_publish_body()).unwrap();
        assert_eq!(plan.podspec.name, "demo");
        assert_eq!(plan.podspec.version, "1.2.3");
        assert_eq!(plan.podspec.extra.get("summary"), Some(&json!("a demo pod")));
        assert_eq!(plan.artifact, Bytes::from_static(&[9, 8, 7]));
    }

    // ---- Specs tail parsing ----

    #[test]
    fn parses_canonical_specs_tail_and_rejects_mis_sharded_paths() {
        assert_eq!(
            parse_specs_tail("f/e/0/demo/1.2.3/demo.podspec.json"),
            Some(("demo".to_string(), "1.2.3".to_string()))
        );
        // Wrong shard, wrong segment count, wrong filename, bad name/version.
        assert_eq!(parse_specs_tail("a/7/5/demo/1.2.3/demo.podspec.json"), None);
        assert_eq!(parse_specs_tail("f/e/0/demo/1.2.3"), None);
        assert_eq!(parse_specs_tail("f/e/0/demo/1.2.3/other.podspec.json"), None);
        assert_eq!(parse_specs_tail("f/e/0/bad/name/1.2.3/bad.podspec.json"), None);
    }

    // ---- blob scope ----

    #[test]
    fn blob_scope_joins_pod_version_and_filename() {
        assert_eq!(
            cocoapods_blob_scope("demo", "1.2.3", "demo-1.2.3.tar.gz"),
            "demo@1.2.3/demo-1.2.3.tar.gz"
        );
    }
}
