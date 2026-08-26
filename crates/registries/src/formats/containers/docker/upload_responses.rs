//! OCI upload/blob response builders — port of
//! `packages/registry-oci/src/oci-upload-responses.ts`.

use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use http::{HeaderName, HeaderValue};

use registry::RequestCtx;

fn empty_response(
    status: http::StatusCode,
    headers: Vec<(&'static str, String)>,
) -> registry::RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::from(Bytes::new()));
    *res.status_mut() = status;
    {
        let map = res.headers_mut();
        map.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        for (name, value) in headers {
            if let (Ok(name), Ok(value)) =
                (HeaderName::from_lowercase(name.as_bytes()), HeaderValue::from_str(&value))
            {
                map.insert(name, value);
            }
        }
    }
    res
}

fn oci_upload_location(base_url: &str, mount_path: &str, image: &str, uuid: &str) -> String {
    format!("{base_url}/{mount_path}/{image}/blobs/uploads/{uuid}")
}

fn oci_blob_location(base_url: &str, mount_path: &str, image: &str, digest: &str) -> String {
    format!("{base_url}/{mount_path}/{image}/blobs/{digest}")
}

/// `ociUploadRange`: `0-<offset-1>`, floored at `0-0` for offset 0.
pub fn oci_upload_range(offset: i64) -> String {
    format!("0-{}", std::cmp::max(0, offset - 1))
}

/// `buildOciBlobCreatedResponse` (POST monolithic / cross-repo mount): 201.
pub fn build_oci_blob_created_response(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
) -> registry::RegistryResponse {
    blob_created_response(&ctx.base_url, &ctx.repo.mount_path, image, digest)
}

/// `buildOciBlobCreatedResponse` over explicit URL parts (pure-logic core).
pub fn blob_created_response(
    base_url: &str,
    mount_path: &str,
    image: &str,
    digest: &str,
) -> registry::RegistryResponse {
    empty_response(
        http::StatusCode::CREATED,
        vec![
            ("location", oci_blob_location(base_url, mount_path, image, digest)),
            ("docker-content-digest", digest.to_string()),
        ],
    )
}

/// `buildOciUploadAcceptedResponse` (POST initiate / PATCH chunk): 202.
pub fn build_oci_upload_accepted_response(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
    offset: i64,
) -> registry::RegistryResponse {
    upload_accepted_response(&ctx.base_url, &ctx.repo.mount_path, image, uuid, offset)
}

/// `buildOciUploadAcceptedResponse` over explicit URL parts.
pub fn upload_accepted_response(
    base_url: &str,
    mount_path: &str,
    image: &str,
    uuid: &str,
    offset: i64,
) -> registry::RegistryResponse {
    empty_response(
        http::StatusCode::ACCEPTED,
        vec![
            ("location", oci_upload_location(base_url, mount_path, image, uuid)),
            ("range", oci_upload_range(offset)),
            ("docker-upload-uuid", uuid.to_string()),
        ],
    )
}

/// `buildOciUploadStatusResponse` (GET upload session): 204, no content-length 0.
pub fn build_oci_upload_status_response(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
    offset: i64,
) -> registry::RegistryResponse {
    upload_status_response(&ctx.base_url, &ctx.repo.mount_path, image, uuid, offset)
}

/// `buildOciUploadStatusResponse` over explicit URL parts.
pub fn upload_status_response(
    base_url: &str,
    mount_path: &str,
    image: &str,
    uuid: &str,
    offset: i64,
) -> registry::RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::from(Bytes::new()));
    *res.status_mut() = http::StatusCode::NO_CONTENT;
    {
        let map = res.headers_mut();
        for (name, value) in [
            ("range", oci_upload_range(offset)),
            ("docker-upload-uuid", uuid.to_string()),
            ("location", oci_upload_location(base_url, mount_path, image, uuid)),
        ] {
            if let (Ok(name), Ok(value)) =
                (HeaderName::from_lowercase(name.as_bytes()), HeaderValue::from_str(&value))
            {
                map.insert(name, value);
            }
        }
    }
    res
}

/// `buildOciUploadCommittedResponse` (PUT finalize): 201 with range headers.
pub fn build_oci_upload_committed_response(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
    size: i64,
) -> registry::RegistryResponse {
    upload_committed_response(&ctx.base_url, &ctx.repo.mount_path, image, digest, size)
}

/// `buildOciUploadCommittedResponse` over explicit URL parts.
pub fn upload_committed_response(
    base_url: &str,
    mount_path: &str,
    image: &str,
    digest: &str,
    size: i64,
) -> registry::RegistryResponse {
    let range = oci_upload_range(size);
    empty_response(
        http::StatusCode::CREATED,
        vec![
            ("location", oci_blob_location(base_url, mount_path, image, digest)),
            ("docker-content-digest", digest.to_string()),
            ("content-range", range.clone()),
            ("range", range),
        ],
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use http::header::{CONTENT_LENGTH, CONTENT_TYPE, LOCATION};

    const BASE: &str = "https://reg.test";
    const MOUNT: &str = "v2/acme/app";

    #[test]
    fn upload_range_math() {
        assert_eq!(oci_upload_range(0), "0-0");
        assert_eq!(oci_upload_range(1), "0-0");
        assert_eq!(oci_upload_range(100), "0-99");
    }

    #[test]
    fn created_response_headers() {
        let res = blob_created_response(BASE, MOUNT, "app", "sha256:abc");
        assert_eq!(res.status(), http::StatusCode::CREATED);
        assert_eq!(res.headers().get("docker-content-digest").unwrap(), "sha256:abc");
        assert_eq!(
            res.headers().get(LOCATION).unwrap(),
            "https://reg.test/v2/acme/app/app/blobs/sha256:abc"
        );
        assert_eq!(res.headers().get(CONTENT_LENGTH).unwrap(), "0");
    }

    #[test]
    fn accepted_response_headers() {
        let res = upload_accepted_response(BASE, MOUNT, "app", "u-1", 512);
        assert_eq!(res.status(), http::StatusCode::ACCEPTED);
        assert_eq!(res.headers().get("range").unwrap(), "0-511");
        assert_eq!(res.headers().get("docker-upload-uuid").unwrap(), "u-1");
        assert_eq!(
            res.headers().get(LOCATION).unwrap(),
            "https://reg.test/v2/acme/app/app/blobs/uploads/u-1"
        );
    }

    #[test]
    fn committed_response_headers() {
        let res = upload_committed_response(BASE, MOUNT, "app", "sha256:abc", 100);
        assert_eq!(res.status(), http::StatusCode::CREATED);
        assert_eq!(res.headers().get("content-range").unwrap(), "0-99");
        assert_eq!(res.headers().get("range").unwrap(), "0-99");
        assert_eq!(res.headers().get("docker-content-digest").unwrap(), "sha256:abc");
    }

    #[test]
    fn status_response_has_no_content_length_zero() {
        let res = upload_status_response(BASE, MOUNT, "app", "u-1", 0);
        assert_eq!(res.status(), http::StatusCode::NO_CONTENT);
        assert_eq!(res.headers().get("range").unwrap(), "0-0");
        assert!(res.headers().get(CONTENT_LENGTH).is_none());
    }

    #[test]
    fn content_type_never_set_on_upload_responses() {
        let res = blob_created_response(BASE, MOUNT, "app", "sha256:abc");
        assert!(res.headers().get(CONTENT_TYPE).is_none());
    }
}
