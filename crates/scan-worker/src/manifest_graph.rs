//! OCI manifest reference extraction for the CAS scan traversal — verbatim
//! port of `packages/registry-oci/src/oci-manifest-graph.ts` (as implemented in
//! `registries::formats::containers::docker::manifest_graph`).
//!
//! The worker cannot import `registries` concretely (ARCHITECTURE-RUST.md hard
//! rule: apps reach formats only via manifests), and the Rust SDK seam
//! flattened the TS plugin hook
//! `scan.contentAddressableManifestGraph.references(raw)` into a combined
//! `referenced_digests` that does not distinguish blob from sub-manifest
//! digests. The breadth-first traversal needs the split, so the pure parser
//! lives here. Keep byte-compatible with the registries implementation.

use serde_json::Value;

/// Split of digests referenced by one OCI manifest/index document
/// (`OciManifestReferenceLists`). Sorted + deduped (BTreeSet parity).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestReferenceLists {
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

fn references_from_value(value: &Value) -> ManifestReferenceLists {
    let mut blobs = std::collections::BTreeSet::new();
    let mut manifests = std::collections::BTreeSet::new();
    let Some(obj) = value.as_object() else {
        return ManifestReferenceLists::default();
    };
    if let Some(config) = obj.get("config") {
        add_descriptor_digest(&mut blobs, config);
    }
    for key in ["layers", "blobs"] {
        if let Some(items) = obj.get(key).and_then(Value::as_array) {
            for descriptor in items {
                add_descriptor_digest(&mut blobs, descriptor);
            }
        }
    }
    if let Some(items) = obj.get("manifests").and_then(Value::as_array) {
        for descriptor in items {
            add_descriptor_digest(&mut manifests, descriptor);
        }
    }
    ManifestReferenceLists {
        blobs: blobs.into_iter().collect(),
        manifests: manifests.into_iter().collect(),
    }
}

/// Parse references from a raw manifest document; unparseable raw yields
/// empty lists (`ociManifestReferences`).
#[must_use]
pub fn manifest_references(raw: &str) -> ManifestReferenceLists {
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => references_from_value(&value),
        Err(_) => ManifestReferenceLists::default(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    // Parity: registries manifest_graph tests — config/layers/blobs are blob
    // refs, `manifests` entries are sub-manifest refs.
    #[test]
    fn splits_blob_and_manifest_references() {
        let raw = serde_json::to_string(&json!({
            "schemaVersion": 2,
            "config": { "digest": "sha256:" .to_owned() + &"a".repeat(64) },
            "layers": [ { "digest": "sha256:".to_owned() + &"b".repeat(64) } ],
            "manifests": [
                { "digest": "sha256:".to_owned() + &"c".repeat(64) },
                { "digest": "sha256:".to_owned() + &"c".repeat(64) },
            ],
        }))
        .unwrap();
        let refs = manifest_references(&raw);
        assert_eq!(refs.blobs.len(), 2);
        assert_eq!(refs.manifests, vec!["sha256:".to_owned() + &"c".repeat(64)]);
    }

    #[test]
    fn unparseable_or_nonobject_raw_yields_empty_lists() {
        assert_eq!(manifest_references("not json"), ManifestReferenceLists::default());
        assert_eq!(manifest_references("[1,2]"), ManifestReferenceLists::default());
    }

    #[test]
    fn overlong_and_missing_digests_are_ignored() {
        let raw = serde_json::to_string(&json!({
            "config": { "digest": "x".repeat(300) },
            "layers": [ {} ],
        }))
        .unwrap();
        assert_eq!(manifest_references(&raw), ManifestReferenceLists::default());
    }
}
