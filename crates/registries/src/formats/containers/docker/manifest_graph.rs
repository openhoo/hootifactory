//! Manifest reference extraction — port of
//! `packages/registry-oci/src/oci-manifest-graph.ts`.
//!
//! Pure functions extracting CAS blob digests (config + layers + blobs) and
//! sub-manifest digests (index `manifests`) from a manifest document. Shared
//! by the manifest lifecycle (blob-existence checks) and the scan provider
//! (dependency graph / referenced digests).

use serde_json::Value;

/// `OciManifestReferenceLists`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OciManifestReferenceLists {
    pub blobs: Vec<String>,
    pub manifests: Vec<String>,
}

fn add_descriptor_digest(out: &mut std::collections::BTreeSet<String>, descriptor: &Value) {
    if let Some(digest) = descriptor.get("digest").and_then(Value::as_str)
        && !digest.is_empty()
        && digest.len() <= 256
    {
        out.insert(digest.to_string());
    }
}

fn references_from_value(value: &Value) -> OciManifestReferenceLists {
    let mut blobs = std::collections::BTreeSet::new();
    let mut manifests = std::collections::BTreeSet::new();
    let Some(obj) = value.as_object() else {
        return OciManifestReferenceLists::default();
    };
    if let Some(config) = obj.get("config") {
        add_descriptor_digest(&mut blobs, config);
    }
    for key in ["layers", "blobs"] {
        if let Some(items) = obj.get(key).and_then(Value::as_array) {
            for item in items {
                add_descriptor_digest(&mut blobs, item);
            }
        }
    }
    if let Some(items) = obj.get("manifests").and_then(Value::as_array) {
        for item in items {
            add_descriptor_digest(&mut manifests, item);
        }
    }
    OciManifestReferenceLists {
        blobs: blobs.into_iter().collect(),
        manifests: manifests.into_iter().collect(),
    }
}

/// `ociManifestReferencesFromValue`.
pub fn oci_manifest_references_from_value(value: &Value) -> OciManifestReferenceLists {
    references_from_value(value)
}

/// `ociManifestReferences`: unparseable raw yields empty lists.
pub fn oci_manifest_references(raw: &str) -> OciManifestReferenceLists {
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => references_from_value(&value),
        Err(_) => OciManifestReferenceLists::default(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_config_layers_blobs_and_manifests() {
        let value = json!({
            "schemaVersion": 2,
            "config": { "mediaType": "c", "digest": "sha256:config", "size": 1 },
            "layers": [
                { "mediaType": "l", "digest": "sha256:layer1", "size": 1 },
                { "mediaType": "l", "digest": "sha256:layer1", "size": 1 }
            ],
            "manifests": [
                { "mediaType": "m", "digest": "sha256:child", "size": 1 }
            ]
        });
        let refs = oci_manifest_references_from_value(&value);
        assert_eq!(refs.blobs, vec!["sha256:config", "sha256:layer1"]);
        assert_eq!(refs.manifests, vec!["sha256:child"]);
    }

    #[test]
    fn artifact_blobs_array_counts_as_blobs() {
        let value = json!({
            "schemaVersion": 2,
            "blobs": [{ "digest": "sha256:payload" }]
        });
        let refs = oci_manifest_references_from_value(&value);
        assert_eq!(refs.blobs, vec!["sha256:payload"]);
    }

    #[test]
    fn unparseable_raw_yields_empty() {
        assert_eq!(oci_manifest_references("not json"), Default::default());
        assert_eq!(oci_manifest_references("[1,2]"), OciManifestReferenceLists::default());
    }

    #[test]
    fn descriptors_without_digest_are_skipped() {
        let value = json!({
            "layers": [{ "mediaType": "l" }, { "digest": "" }]
        });
        assert_eq!(oci_manifest_references_from_value(&value).blobs, Vec::<String>::new());
    }
}
