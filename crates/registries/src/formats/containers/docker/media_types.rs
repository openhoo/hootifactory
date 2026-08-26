//! OCI / Docker manifest + config media types — port of
//! `packages/registry-oci/src/oci-media-types.ts`.

/// `OCI_MEDIA_TYPES`.
#[derive(Debug)]
pub struct OciMediaTypes;

impl OciMediaTypes {
    pub const MANIFEST_V1: &str = "application/vnd.oci.image.manifest.v1+json";
    pub const IMAGE_INDEX_V1: &str = "application/vnd.oci.image.index.v1+json";
    pub const CONFIG_V1: &str = "application/vnd.oci.image.config.v1+json";
    pub const LAYER_TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
    pub const EMPTY_V1: &str = "application/vnd.oci.empty.v1+json";
    pub const DOCKER_MANIFEST_V2: &str = "application/vnd.docker.distribution.manifest.v2+json";
    pub const DOCKER_MANIFEST_LIST_V2: &str =
        "application/vnd.docker.distribution.manifest.list.v2+json";
    pub const DOCKER_CONFIG_V1: &str = "application/vnd.docker.container.image.v1+json";
    pub const DOCKER_LAYER_GZIP: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";
}

/// An OCI content descriptor (`OciDescriptor`).
#[derive(Clone, Debug, PartialEq)]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    pub artifact_type: Option<String>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn media_type_strings_match_ts_exactly() {
        assert_eq!(OciMediaTypes::MANIFEST_V1, "application/vnd.oci.image.manifest.v1+json");
        assert_eq!(OciMediaTypes::IMAGE_INDEX_V1, "application/vnd.oci.image.index.v1+json");
        assert_eq!(
            OciMediaTypes::DOCKER_MANIFEST_V2,
            "application/vnd.docker.distribution.manifest.v2+json"
        );
        assert_eq!(
            OciMediaTypes::DOCKER_MANIFEST_LIST_V2,
            "application/vnd.docker.distribution.manifest.list.v2+json"
        );
    }
}
