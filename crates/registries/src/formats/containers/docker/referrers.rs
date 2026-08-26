//! OCI referrers listing — port of `packages/registry-oci/src/oci-referrers.ts`.

use bytes::Bytes;
use http::{HeaderName, HeaderValue};
use serde_json::json;

use hooti_core::errors::RegistryError;
use registry::ManifestRecord;

use super::media_types::OciMediaTypes;
use super::validation::{manifest_annotations, parse_manifest_raw, referrer_artifact_type};

/// `parseOciReferrersQuery`: optional `artifactType` filter.
pub fn parse_oci_referrers_query(
    query_pairs: &[(String, String)],
) -> Result<Option<String>, RegistryError> {
    let mut artifact_type: Option<String> = None;
    for (key, raw) in query_pairs {
        if key == "artifactType" {
            let decoded = percent_encoding::percent_decode_str(raw)
                .decode_utf8()
                .map_err(|_| invalid_referrers_query())?
                .into_owned();
            if decoded.is_empty() || decoded.len() > 255 {
                return Err(invalid_referrers_query());
            }
            artifact_type = Some(decoded);
        }
    }
    Ok(artifact_type)
}

fn invalid_referrers_query() -> RegistryError {
    hooti_core::errors::Errors::manifest_invalid(Some(serde_json::json!({
        "reason": "invalid referrers query"
    })))
}

/// `buildOciReferrerDescriptor`: parse the raw manifest and project the
/// descriptor fields (artifactType fallback to config media type).
pub fn build_oci_referrer_descriptor(row: &ManifestRecord) -> serde_json::Value {
    let parsed = parse_manifest_raw(std::str::from_utf8(&row.raw).unwrap_or_default());
    let mut descriptor = json!({
        "mediaType": row.media_type,
        "digest": row.digest,
        "size": row.size,
    });
    if let Some(artifact_type) = referrer_artifact_type(&parsed, &row.media_type) {
        descriptor["artifactType"] = json!(artifact_type);
    }
    if let Some(annotations) = manifest_annotations(&parsed) {
        descriptor["annotations"] =
            json!(annotations.into_iter().collect::<std::collections::BTreeMap<String, String>>());
    }
    descriptor
}

/// `buildOciReferrersResponse`: image-index document with the applied-filter
/// header when an `artifactType` filter was requested.
pub fn build_oci_referrers_response(
    manifests: Vec<serde_json::Value>,
    artifact_type_filter: Option<&str>,
) -> registry::RegistryResponse {
    let body = json!({
        "schemaVersion": 2,
        "mediaType": OciMediaTypes::IMAGE_INDEX_V1,
        "manifests": manifests,
    });
    let bytes = Bytes::from(serde_json::to_vec(&body).unwrap_or_else(|_| b"null".to_vec()));
    let mut res = http::Response::new(axum::body::Body::from(bytes));
    *res.status_mut() = http::StatusCode::OK;
    {
        let map = res.headers_mut();
        map.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(OciMediaTypes::IMAGE_INDEX_V1),
        );
        if artifact_type_filter.is_some() {
            map.insert(
                HeaderName::from_static("oci-filters-applied"),
                HeaderValue::from_static("artifactType"),
            );
        }
    }
    res
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use bytes::Bytes;

    fn record(raw: &str, media_type: &str) -> ManifestRecord {
        ManifestRecord {
            id: "manifest_1".to_string(),
            repository_id: "repo_1".to_string(),
            digest: "sha256:".to_string() + &"a".repeat(64),
            media_type: media_type.to_string(),
            artifact_type: None,
            subject_digest: None,
            raw: Bytes::from(raw.to_string()),
            size: raw.len() as i64,
            config_digest: None,
        }
    }

    #[test]
    fn parses_artifact_type_filter() {
        let pairs = vec![("artifactType".to_string(), "application%2Fvnd.test".to_string())];
        assert_eq!(
            parse_oci_referrers_query(&pairs).unwrap_or_else(|e| panic!("rejected: {e}")),
            Some("application/vnd.test".to_string())
        );
        assert_eq!(
            parse_oci_referrers_query(&[]).unwrap_or_else(|e| panic!("rejected: {e}")),
            None
        );
    }

    #[test]
    fn rejects_invalid_filter() {
        let pairs = vec![("artifactType".to_string(), String::new())];
        assert!(parse_oci_referrers_query(&pairs).is_err());
    }

    #[test]
    fn referrer_descriptor_projects_artifact_type_and_annotations() {
        let raw = r#"{
            "schemaVersion": 2,
            "artifactType": "application/vnd.example.sbom",
            "annotations": { "org.opencontainers.artifact.created": "2026-01-01T00:00:00Z" }
        }"#;
        let descriptor = build_oci_referrer_descriptor(&record(raw, OciMediaTypes::MANIFEST_V1));
        assert_eq!(descriptor["artifactType"], "application/vnd.example.sbom");
        assert_eq!(descriptor["size"], raw.len() as i64);
        assert!(descriptor.get("annotations").is_some());
    }

    #[test]
    fn image_manifest_falls_back_to_config_media_type() {
        let raw = r#"{
            "schemaVersion": 2,
            "config": { "mediaType": "application/vnd.example.config" }
        }"#;
        let descriptor = build_oci_referrer_descriptor(&record(raw, OciMediaTypes::MANIFEST_V1));
        assert_eq!(descriptor["artifactType"], "application/vnd.example.config");
    }

    #[test]
    fn response_carries_index_shape_and_filter_header() {
        let res = build_oci_referrers_response(Vec::new(), Some("application/vnd.test"));
        assert_eq!(res.status(), http::StatusCode::OK);
        assert_eq!(
            res.headers().get(http::header::CONTENT_TYPE).unwrap(),
            OciMediaTypes::IMAGE_INDEX_V1
        );
        assert_eq!(res.headers().get("oci-filters-applied").unwrap(), "artifactType");

        let res = build_oci_referrers_response(Vec::new(), None);
        assert!(res.headers().get("oci-filters-applied").is_none());
    }
}
