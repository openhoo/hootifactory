//! Pure OCI validation helpers — port of `packages/registry-oci/src/oci-validation.ts`.
//!
//! Name/tag/digest grammar, Accept-header media-type negotiation, manifest
//! document validation (descriptor caps), content-range/range parsing, and
//! reference parsing. No I/O; every error maps into the shared registry
//! error vocabulary.

use hooti_core::errors::{Errors, RegistryError};
use serde_json::Value;

use super::media_types::OciMediaTypes;

pub const OCI_ARTIFACT_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.artifact.manifest.v1+json";

/// Manifest media types a PUT may declare.
pub const SUPPORTED_MANIFEST_MEDIA_TYPES: &[&str] = &[
    OciMediaTypes::MANIFEST_V1,
    OciMediaTypes::IMAGE_INDEX_V1,
    OciMediaTypes::DOCKER_MANIFEST_V2,
    OciMediaTypes::DOCKER_MANIFEST_LIST_V2,
    OCI_ARTIFACT_MANIFEST_MEDIA_TYPE,
];

const IMAGE_MANIFEST_MEDIA_TYPES: &[&str] =
    &[OciMediaTypes::MANIFEST_V1, OciMediaTypes::DOCKER_MANIFEST_V2];
const IMAGE_INDEX_MEDIA_TYPES: &[&str] =
    &[OciMediaTypes::IMAGE_INDEX_V1, OciMediaTypes::DOCKER_MANIFEST_LIST_V2];

pub const MAX_OCI_DESCRIPTOR_ARRAY_ITEMS: usize = 4096;
pub const MAX_OCI_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// OCI image-name grammar (`NAME_RE`): lowercase path segments with
/// `.`, `_`, `__`, `-`/`-+` separators.
pub const OCI_IMAGE_NAME_RE: &str =
    r"^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$";
/// OCI tag grammar (`TAG_RE`).
pub const OCI_TAG_RE: &str = r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$";

/// `ManifestReference`: digest- or tag-shaped reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestReference {
    Digest(String),
    Tag(String),
}

impl ManifestReference {
    pub fn value(&self) -> &str {
        match self {
            ManifestReference::Digest(v) | ManifestReference::Tag(v) => v,
        }
    }

    pub fn is_digest(&self) -> bool {
        matches!(self, ManifestReference::Digest(_))
    }
}

fn regex(pattern: &'static str) -> &'static regex::Regex {
    static NAME: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(OCI_IMAGE_NAME_RE));
    static TAG: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(OCI_TAG_RE));
    match pattern {
        OCI_IMAGE_NAME_RE => &NAME,
        _ => &TAG,
    }
}

fn matches(pattern: &'static str, value: &str) -> bool {
    regex(pattern).is_match(value)
}

/// `isValidDigest` (`core::digest`): `sha256:` + 64 lowercase hex chars.
pub fn is_valid_digest(value: &str) -> bool {
    hooti_core::digest::is_valid_digest(value)
}

/// `assertImageName`.
pub fn assert_image_name(name: &str) -> Result<(), RegistryError> {
    if name.is_empty() || name.len() > 512 || !matches(OCI_IMAGE_NAME_RE, name) {
        return Err(Errors::name_invalid(Some(serde_json::json!({
            "reason": "invalid image name"
        }))));
    }
    Ok(())
}

/// `assertTag`.
pub fn assert_tag(tag: &str) -> Result<(), RegistryError> {
    if tag.is_empty() || tag.len() > 128 || !matches(OCI_TAG_RE, tag) {
        return Err(Errors::tag_invalid(Some(serde_json::json!({
            "reason": "invalid tag"
        }))));
    }
    Ok(())
}

/// `parseReference`: digest reference, else tag; `sha256:`-prefixed but
/// digest-invalid values are rejected as DIGEST_INVALID.
pub fn parse_reference(reference: &str) -> Result<ManifestReference, RegistryError> {
    if reference.is_empty() || reference.len() > 256 {
        return Err(Errors::name_invalid(Some(serde_json::json!({
            "reason": "invalid manifest reference"
        }))));
    }
    if is_valid_digest(reference) {
        return Ok(ManifestReference::Digest(reference.to_string()));
    }
    if reference.starts_with("sha256:") {
        return Err(Errors::digest_invalid(Some(serde_json::json!({
            "reference": reference
        }))));
    }
    assert_tag(reference)
        .map_err(|_| Errors::tag_invalid(Some(serde_json::json!({ "reason": "invalid tag" }))))?;
    Ok(ManifestReference::Tag(reference.to_string()))
}

fn normalize_media_type(value: Option<&str>) -> Option<String> {
    let media_type = value?.split(';').next()?.trim().to_ascii_lowercase();
    if media_type.is_empty() { None } else { Some(media_type) }
}

/// `acceptsMediaType`: RFC-compatible Accept negotiation with q-values;
/// an absent/blank header accepts everything.
pub fn accepts_media_type(accept_header: Option<&str>, media_type: &str) -> bool {
    let Some(header) = accept_header else { return true };
    if header.trim().is_empty() {
        return true;
    }
    let Some(normalized) = normalize_media_type(Some(media_type)) else {
        return false;
    };
    for item in header.split(',') {
        let mut parts = item.split(';');
        let Some(range_raw) = parts.next() else { continue };
        let range = range_raw.trim().to_ascii_lowercase();
        if range.is_empty() {
            continue;
        }
        let mut q = 1.0_f64;
        for part in parts {
            let mut kv = part.splitn(2, '=');
            let key = kv.next().map(str::trim).map(str::to_ascii_lowercase);
            let value = kv.next().map(str::trim).map(str::to_ascii_lowercase);
            if key.as_deref() == Some("q")
                && let Some(value) = value
                && let Ok(parsed) = value.parse::<f64>()
            {
                q = parsed;
            }
        }
        if q <= 0.0 {
            continue;
        }
        if range == normalized || range == "*/*" {
            return true;
        }
        if range.ends_with("/*") && normalized.starts_with(range.trim_end_matches('*')) {
            return true;
        }
    }
    false
}

/// A validated OCI content descriptor (`OciDescriptor`).
#[derive(Clone, Debug, PartialEq)]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    pub artifact_type: Option<String>,
}
/// `validateDescriptor`: digest shape, size bounds, media-type presence, and
/// per-descriptor artifactType checks. Shared by PUT parsing (subject/config)
/// and the manifest validators.
pub fn validate_descriptor(value: &Value, field: &str) -> Result<OciDescriptor, RegistryError> {
    let invalid =
        |reason: String| Errors::manifest_invalid(Some(serde_json::json!({ "reason": reason })));
    let Some(obj) = value.as_object() else {
        return Err(invalid(format!("{field} must be a valid descriptor")));
    };
    let media_type = obj.get("mediaType").and_then(Value::as_str);
    let digest = obj.get("digest").and_then(Value::as_str);
    let size = obj.get("size").and_then(Value::as_i64);
    // Field-level parity: digest problems beat size problems, both beat the
    // generic descriptor message (TS zod issue inspection order).
    let invalid_digest = match digest {
        Some(digest) => digest.is_empty() || digest.len() > 256 || !is_valid_digest(digest),
        None => true,
    };
    let invalid_size = match size {
        Some(size) => size < 0,
        None => true,
    };
    let invalid_media_type = match media_type {
        Some(media_type) => media_type.is_empty() || media_type.len() > 255,
        None => true,
    };
    if invalid_digest {
        return Err(Errors::digest_invalid(Some(serde_json::json!({
            "reason": format!("{field}.digest is invalid")
        }))));
    }
    if invalid_size {
        return Err(Errors::size_invalid(Some(serde_json::json!({
            "reason": format!("{field}.size is invalid")
        }))));
    }
    if invalid_media_type {
        return Err(invalid(format!("{field} must be a valid descriptor")));
    }
    let artifact_type = match obj.get("artifactType") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str() {
            Some(s) if !s.is_empty() && s.len() <= 255 => Some(s.to_string()),
            _ => return Err(invalid(format!("{field} must be a valid descriptor"))),
        },
    };
    Ok(OciDescriptor {
        media_type: media_type.unwrap_or_default().to_string(),
        digest: digest.unwrap_or_default().to_string(),
        size: size.unwrap_or_default(),
        artifact_type,
    })
}

fn assert_descriptor_array_within_cap(
    value: Option<&Value>,
    field: &str,
) -> Result<(), RegistryError> {
    let Some(value) = value else { return Ok(()) };
    // A present-but-non-array descriptor field would silently drop ALL
    // extracted references downstream — reject the type mismatch outright.
    let Some(items) = value.as_array() else {
        return Err(Errors::manifest_invalid(Some(serde_json::json!({
            "reason": format!("{field} must be an array")
        }))));
    };
    if items.len() > MAX_OCI_DESCRIPTOR_ARRAY_ITEMS {
        return Err(Errors::manifest_invalid(Some(serde_json::json!({
            "reason": format!(
                "{field} must contain at most {MAX_OCI_DESCRIPTOR_ARRAY_ITEMS} descriptors"
            )
        }))));
    }
    Ok(())
}

fn validate_descriptor_array(
    value: Option<&Value>,
    field: &str,
) -> Result<Vec<OciDescriptor>, RegistryError> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let Some(items) = value.as_array() else {
        return Ok(Vec::new()); // cap check already rejected non-arrays
    };
    items
        .iter()
        .enumerate()
        .map(|(i, item)| validate_descriptor(item, &format!("{field}[{i}]")))
        .collect()
}

/// `manifestMediaType`: content-type wins over the body mediaType; both must
/// be supported and must agree.
pub fn manifest_media_type(
    content_type_header: Option<&str>,
    parsed: &Value,
) -> Result<String, RegistryError> {
    let content_type = normalize_media_type(content_type_header);
    let body_media_type =
        parsed.get("mediaType").and_then(Value::as_str).and_then(|s| normalize_media_type(Some(s)));
    let media_type = content_type.clone().or(body_media_type.clone());
    let Some(media_type) = media_type else {
        return Err(Errors::manifest_invalid(Some(serde_json::json!({
            "reason": "manifest media type is required"
        }))));
    };
    if !SUPPORTED_MANIFEST_MEDIA_TYPES.contains(&media_type.as_str()) {
        return Err(Errors::unsupported(Some(serde_json::json!({
            "reason": "unsupported manifest media type",
            "mediaType": media_type
        }))));
    }
    if let Some(body) = &body_media_type
        && *body != media_type
    {
        return Err(Errors::manifest_invalid(Some(serde_json::json!({
            "reason": "content-type does not match manifest mediaType",
            "contentType": media_type,
            "mediaType": body
        }))));
    }
    Ok(media_type)
}

/// `validateManifest`: schemaVersion, descriptor caps on every array, then
/// per-media-type shape checks.
pub fn validate_manifest(parsed: &Value, media_type: &str) -> Result<(), RegistryError> {
    let invalid =
        |reason: &str| Errors::manifest_invalid(Some(serde_json::json!({ "reason": reason })));
    if parsed.get("schemaVersion").and_then(Value::as_i64) != Some(2) {
        return Err(invalid("schemaVersion must be 2"));
    }
    // Cap every descriptor array so a media-type-mismatched array cannot
    // bypass the fan-out guard on PUT.
    assert_descriptor_array_within_cap(parsed.get("layers"), "layers")?;
    assert_descriptor_array_within_cap(parsed.get("blobs"), "blobs")?;
    assert_descriptor_array_within_cap(parsed.get("manifests"), "manifests")?;

    if IMAGE_MANIFEST_MEDIA_TYPES.contains(&media_type) {
        validate_descriptor(parsed.get("config").unwrap_or(&Value::Null), "config")?;
        if parsed.get("layers").and_then(Value::as_array).is_none() {
            return Err(invalid("layers must be an array"));
        }
        validate_descriptor_array(parsed.get("layers"), "layers")?;
        return Ok(());
    }
    if IMAGE_INDEX_MEDIA_TYPES.contains(&media_type) {
        if parsed.get("manifests").and_then(Value::as_array).is_none() {
            return Err(invalid("manifests must be an array"));
        }
        validate_descriptor_array(parsed.get("manifests"), "manifests")?;
        return Ok(());
    }
    if media_type == OCI_ARTIFACT_MANIFEST_MEDIA_TYPE {
        if let Some(artifact_type) = parsed.get("artifactType")
            && !artifact_type.is_null()
            && artifact_type.as_str().is_none()
        {
            return Err(invalid("artifactType must be a string"));
        }
        validate_descriptor_array(parsed.get("blobs"), "blobs")?;
    }
    Ok(())
}

/// `parseManifestRequestRaw`: the PUT body must be a JSON object.
pub fn parse_manifest_request_raw(raw: &str) -> Result<Value, RegistryError> {
    match serde_json::from_str::<Value>(raw) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(Errors::manifest_invalid(Some(serde_json::json!({
            "reason": "manifest must be a JSON object"
        })))),
    }
}

/// `parseManifestRaw`: reads tolerate non-object JSON (`{ schemaVersion: 2 }`).
pub fn parse_manifest_raw(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(v @ Value::Object(_)) => v,
        _ => serde_json::json!({ "schemaVersion": 2 }),
    }
}

/// `referrerArtifactType`: explicit `artifactType`, else image-manifest
/// config media type.
pub fn referrer_artifact_type(manifest: &Value, media_type: &str) -> Option<String> {
    if let Some(artifact_type) = manifest.get("artifactType").and_then(Value::as_str)
        && !artifact_type.is_empty()
    {
        return Some(artifact_type.to_string());
    }
    if IMAGE_MANIFEST_MEDIA_TYPES.contains(&media_type)
        && let Some(config) = manifest.get("config")
        && let Some(media_type) = config.get("mediaType").and_then(Value::as_str)
        && !media_type.is_empty()
    {
        return Some(media_type.to_string());
    }
    None
}

/// `manifestAnnotations`: string→string annotations, `None` when absent,
/// mistyped, or empty.
pub fn manifest_annotations(manifest: &Value) -> Option<Vec<(String, String)>> {
    let annotations = manifest.get("annotations")?.as_object()?;
    let mut out = Vec::new();
    for (key, value) in annotations {
        out.push((key.clone(), value.as_str()?.to_string()));
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_content_range(value: Option<&str>) -> Result<Option<(i64, i64)>, RegistryError> {
    let Some(value) = value else { return Ok(None) };
    let invalid = || {
        Errors::blob_upload_invalid(Some(serde_json::json!({
            "reason": "invalid content-range",
            "contentRange": value
        })))
    };
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix("bytes").map(|rest| rest.trim_start()).unwrap_or(trimmed);
    let Some((start_raw, end_raw)) = rest.split_once('-') else {
        return Err(invalid());
    };
    let end_raw = end_raw.split('/').next().unwrap_or_default();
    let (Ok(start), Ok(end)) = (start_raw.parse::<i64>(), end_raw.parse::<i64>()) else {
        return Err(invalid());
    };
    if end < start {
        return Err(invalid());
    }
    Ok(Some((start, end)))
}

/// `validateContentRange`.
pub fn validate_content_range(
    content_range_header: Option<&str>,
    expected_start: i64,
    chunk_length: i64,
) -> Result<(), RegistryError> {
    let Some(content_range) = content_range_header else { return Ok(()) };
    if chunk_length == 0 {
        return Err(Errors::blob_upload_invalid(Some(serde_json::json!({
            "reason": "content-range with empty chunk",
            "contentRange": content_range
        }))));
    }
    let range = parse_content_range(Some(content_range))?;
    let expected_end = expected_start + chunk_length - 1;
    if range != Some((expected_start, expected_end)) {
        return Err(Errors::blob_upload_invalid(Some(serde_json::json!({
            "reason": "content-range does not match upload offset",
            "expected": format!("{expected_start}-{expected_end}"),
            "got": content_range
        }))));
    }
    Ok(())
}

/// `requestBodyLength`: content-length first, else the content-range span.
pub fn request_body_length(
    content_length_header: Option<&str>,
    content_range_header: Option<&str>,
) -> Option<i64> {
    if let Some(content_length) = content_length_header
        && let Ok(parsed) = content_length.parse::<i64>()
        && parsed >= 0
    {
        return Some(parsed);
    }
    parse_content_range(content_range_header).ok().flatten().map(|(start, end)| end - start + 1)
}

/// `parseBlobRange`: single `bytes=` range against a blob of `size` bytes.
pub fn parse_blob_range(
    value: Option<&str>,
    size: i64,
) -> Result<Option<(i64, i64)>, RegistryError> {
    let Some(value) = value else { return Ok(None) };
    let invalid = |reason: &str| {
        Errors::blob_upload_invalid(Some(serde_json::json!({
            "reason": reason,
            "range": value
        })))
    };
    let trimmed = value.trim();
    let invalid_header = trimmed.len() > 128
        || !trimmed.to_ascii_lowercase().starts_with("bytes=")
        || trimmed[6..].contains(',')
        || !trimmed[6..].chars().all(|c| c.is_ascii_digit() || c == '-');
    if invalid_header {
        return Err(invalid("invalid range"));
    }
    let spec = &trimmed[6..];
    let Some((start_raw, end_raw)) = spec.split_once('-') else {
        return Err(invalid("invalid range"));
    };
    if start_raw.is_empty() && end_raw.is_empty() {
        return Err(invalid("invalid range"));
    }
    if start_raw.is_empty() {
        let Ok(suffix) = end_raw.parse::<i64>() else {
            return Err(invalid("unsatisfiable range"));
        };
        if suffix <= 0 || size == 0 {
            return Err(invalid("unsatisfiable range"));
        }
        return Ok(Some((std::cmp::max(0, size - suffix), size - 1)));
    }
    let Ok(start) = start_raw.parse::<i64>() else {
        return Err(invalid("unsatisfiable range"));
    };
    let requested_end = if end_raw.is_empty() {
        size - 1
    } else {
        match end_raw.parse::<i64>() {
            Ok(end) => end,
            Err(_) => return Err(invalid("unsatisfiable range")),
        }
    };
    if start > requested_end || start >= size {
        return Err(invalid("unsatisfiable range"));
    }
    Ok(Some((start, std::cmp::min(requested_end, size - 1))))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    const D64_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const D64_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const D64_D: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    fn detail_of(err: RegistryError) -> Value {
        err.detail.unwrap_or(Value::Null)
    }

    #[test]
    fn parses_manifest_references_into_digest_and_tag_variants() {
        assert_eq!(parse_reference(D64_A).unwrap(), ManifestReference::Digest(D64_A.to_string()));
        assert_eq!(
            parse_reference("latest").unwrap(),
            ManifestReference::Tag("latest".to_string())
        );
        assert!(parse_reference("sha256:bad").is_err());
    }

    #[test]
    fn matches_accept_header_media_ranges_without_accepting_q_zero_entries() {
        let manifest_v1 = OciMediaTypes::MANIFEST_V1;
        assert!(accepts_media_type(None, manifest_v1));
        assert!(accepts_media_type(Some(manifest_v1), manifest_v1));
        assert!(accepts_media_type(Some("application/*"), manifest_v1));
        assert!(accepts_media_type(Some("*/*"), manifest_v1));
        assert!(!accepts_media_type(Some(OciMediaTypes::IMAGE_INDEX_V1), manifest_v1));
        assert!(accepts_media_type(
            Some(&format!(
                "{}; q=0, {}; q=0.5",
                OciMediaTypes::IMAGE_INDEX_V1,
                OciMediaTypes::MANIFEST_V1
            )),
            manifest_v1
        ));
        assert!(!accepts_media_type(
            Some(&format!("{}; q=0", OciMediaTypes::MANIFEST_V1)),
            manifest_v1
        ));
    }

    #[test]
    fn normalizes_and_validates_blob_byte_ranges() {
        assert_eq!(parse_blob_range(None, 10).unwrap(), None);
        assert_eq!(parse_blob_range(Some("bytes=2-5"), 10).unwrap(), Some((2, 5)));
        assert_eq!(parse_blob_range(Some("bytes=7-"), 10).unwrap(), Some((7, 9)));
        assert_eq!(parse_blob_range(Some("bytes=-4"), 10).unwrap(), Some((6, 9)));
        assert!(parse_blob_range(Some("bytes=10-11"), 10).is_err());
        assert!(parse_blob_range(Some("bytes=1-2,3-4"), 10).is_err());
    }

    #[test]
    fn validates_content_range_against_the_expected_upload_offset() {
        let header = "bytes 3-5/*";
        assert!(validate_content_range(Some(header), 3, 3).is_ok());
        assert!(validate_content_range(Some(header), 0, 3).is_err());
        assert!(validate_content_range(Some(header), 3, 0).is_err());
    }

    #[test]
    fn checks_image_manifest_media_type_and_required_descriptors() {
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OciMediaTypes::MANIFEST_V1,
            "config": {
                "mediaType": OciMediaTypes::CONFIG_V1,
                "digest": D64_B,
                "size": 2,
            },
            "layers": [],
        });

        let media_type = manifest_media_type(
            Some(&format!("{}; charset=utf-8", OciMediaTypes::MANIFEST_V1)),
            &manifest,
        )
        .unwrap();
        assert_eq!(media_type, OciMediaTypes::MANIFEST_V1);
        validate_manifest(&manifest, &media_type).unwrap();
        let missing_layers = json!({
            "schemaVersion": 2,
            "mediaType": OciMediaTypes::MANIFEST_V1,
            "config": {
                "mediaType": OciMediaTypes::CONFIG_V1,
                "digest": D64_B,
                "size": 2,
            },
        });
        assert!(validate_manifest(&missing_layers, &media_type).is_err());
    }

    #[test]
    fn caps_image_index_descriptor_arrays_before_manifest_reference_checks() {
        let descriptor = json!({
            "mediaType": OciMediaTypes::MANIFEST_V1,
            "digest": D64_D,
            "size": 1,
        });
        let manifests = std::iter::repeat_n(descriptor.clone(), MAX_OCI_DESCRIPTOR_ARRAY_ITEMS + 1);
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OciMediaTypes::IMAGE_INDEX_V1,
            "manifests": manifests.collect::<Vec<_>>(),
        });

        let err = validate_manifest(&manifest, OciMediaTypes::IMAGE_INDEX_V1)
            .expect_err("oversized array must be rejected");
        assert_eq!(
            detail_of(err),
            json!({ "reason": format!("manifests must contain at most {MAX_OCI_DESCRIPTOR_ARRAY_ITEMS} descriptors") })
        );
    }

    #[test]
    fn caps_descriptor_arrays_that_do_not_match_the_declared_media_type() {
        let descriptor = json!({
            "mediaType": OciMediaTypes::MANIFEST_V1,
            "digest": D64_D,
            "size": 1,
        });
        let oversized: Vec<Value> =
            std::iter::repeat_n(descriptor, MAX_OCI_DESCRIPTOR_ARRAY_ITEMS + 1).collect();
        let expect_cap_rejection = |manifest: &Value, media_type: &str, field: &str| {
            let err = validate_manifest(manifest, media_type)
                .expect_err("oversized mismatched array must be rejected");
            assert_eq!(
                detail_of(err),
                json!({ "reason": format!("{field} must contain at most {MAX_OCI_DESCRIPTOR_ARRAY_ITEMS} descriptors") })
            );
        };

        // Image manifest with valid config+layers but a mismatched oversized `manifests` array.
        expect_cap_rejection(
            &json!({
                "schemaVersion": 2,
                "mediaType": OciMediaTypes::MANIFEST_V1,
                "config": {
                    "mediaType": OciMediaTypes::CONFIG_V1,
                    "digest": D64_B,
                    "size": 2,
                },
                "layers": [],
                "manifests": oversized,
            }),
            OciMediaTypes::MANIFEST_V1,
            "manifests",
        );

        // Image index with valid manifests but a mismatched oversized `blobs` array.
        expect_cap_rejection(
            &json!({
                "schemaVersion": 2,
                "mediaType": OciMediaTypes::IMAGE_INDEX_V1,
                "manifests": [],
                "blobs": oversized,
            }),
            OciMediaTypes::IMAGE_INDEX_V1,
            "blobs",
        );

        // Image index with valid manifests but a mismatched oversized `layers` array.
        expect_cap_rejection(
            &json!({
                "schemaVersion": 2,
                "mediaType": OciMediaTypes::IMAGE_INDEX_V1,
                "manifests": [],
                "layers": oversized,
            }),
            OciMediaTypes::IMAGE_INDEX_V1,
            "layers",
        );
    }

    #[test]
    fn rejects_present_non_array_descriptor_fields_that_do_not_match_the_declared_media_type() {
        let expect_array_rejection = |manifest: &Value, media_type: &str, field: &str| {
            let err = validate_manifest(manifest, media_type)
                .expect_err("non-array descriptor field must be rejected");
            assert_eq!(detail_of(err), json!({ "reason": format!("{field} must be an array") }));
        };

        // Image manifest with valid config+layers but a non-array `manifests` field.
        expect_array_rejection(
            &json!({
                "schemaVersion": 2,
                "mediaType": OciMediaTypes::MANIFEST_V1,
                "config": {
                    "mediaType": OciMediaTypes::CONFIG_V1,
                    "digest": D64_B,
                    "size": 2,
                },
                "layers": [],
                "manifests": "not-an-array",
            }),
            OciMediaTypes::MANIFEST_V1,
            "manifests",
        );

        // Image index with valid manifests but a non-array `blobs` field.
        expect_array_rejection(
            &json!({
                "schemaVersion": 2,
                "mediaType": OciMediaTypes::IMAGE_INDEX_V1,
                "manifests": [],
                "blobs": { "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" },
            }),
            OciMediaTypes::IMAGE_INDEX_V1,
            "blobs",
        );
    }

    #[test]
    fn parses_stored_manifest_json_as_an_object_or_falls_back_for_referrer_metadata() {
        assert_eq!(
            parse_manifest_raw(r#"{"schemaVersion": 2, "artifactType": "test"}"#),
            json!({ "schemaVersion": 2, "artifactType": "test" })
        );
        assert_eq!(parse_manifest_raw("not json"), json!({ "schemaVersion": 2 }));
        assert_eq!(parse_manifest_raw("[]"), json!({ "schemaVersion": 2 }));
    }
}
