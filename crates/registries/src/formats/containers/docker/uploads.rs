//! OCI blob upload flows — port of `packages/registry-oci/src/oci-uploads.ts`.
//!
//! The TS implementation drives staging chunks + session locks by hand; the
//! Rust platform folds that into [`registry::RegistryData::upload_session_resume`]
//! and [`registry::RegistryData::upload_session_complete_chunked`]. This module
//! keeps the protocol surface: monolithic POST (digest or session), cross-repo
//! mount, status, PATCH chunk, PUT finalize, DELETE cancel.

use bytes::Bytes;
use futures::StreamExt;
use hooti_core::errors::{Errors, RegistryError};
use registry::{ByteStream, RequestCtx};

use super::upload_responses::{
    build_oci_blob_created_response, build_oci_upload_accepted_response,
    build_oci_upload_committed_response, build_oci_upload_status_response,
};
use super::validation::{is_valid_digest, request_body_length, validate_content_range};

const UPLOAD_TTL_SECS: i64 = 24 * 60 * 60;

fn digest_error(detail: serde_json::Value) -> RegistryError {
    Errors::digest_invalid(Some(detail))
}

fn blob_upload_invalid(reason: &str, extra: Option<serde_json::Value>) -> RegistryError {
    let mut detail = serde_json::json!({ "reason": reason });
    if let Some(extra) = extra
        && let (Some(obj), Some(extra)) = (detail.as_object_mut(), extra.as_object())
    {
        for (key, value) in extra {
            obj.insert(key.clone(), value.clone());
        }
    }
    Errors::blob_upload_invalid(Some(detail))
}

fn blob_upload_unknown(detail: serde_json::Value) -> RegistryError {
    Errors::blob_upload_unknown(Some(detail))
}

/// `mapDigestError`: digest mismatches from blob ingestion surface as
/// DIGEST_INVALID with the expected digest attached.
fn map_digest_error(err: RegistryError, expected: &str) -> RegistryError {
    if err.code == hooti_core::errors::RegistryErrorCode::DigestInvalid {
        digest_error(serde_json::json!({
            "expected": expected,
            "error": err.message
        }))
    } else {
        err
    }
}

/// Collect the request body as one buffer (manifests and monolithic POSTs).
pub async fn body_bytes(req: &mut axum::extract::Request) -> Result<Bytes, RegistryError> {
    let body = std::mem::replace(req.body_mut(), axum::body::Body::empty());
    // API middleware wraps every raw body in a hard streaming limit before
    // registry dispatch; this only folds the already-bounded frame loop.
    let data = axum::body::to_bytes(body, usize::MAX).await.map_err(|err| {
        Errors::blob_upload_invalid(Some(serde_json::json!({ "reason": err.to_string() })))
    })?;
    Ok(data)
}

fn byte_stream_from_bytes(data: Bytes) -> ByteStream {
    let stream = futures::stream::iter(vec![Ok::<Bytes, RegistryError>(data)]);
    Box::pin(stream)
}

/// `parseUploadUuid`.
fn parse_upload_uuid(uuid: &str) -> Result<String, RegistryError> {
    if uuid::Uuid::parse_str(uuid).is_ok() {
        Ok(uuid.to_string())
    } else {
        Err(blob_upload_unknown(serde_json::json!({
            "reason": "invalid upload uuid"
        })))
    }
}

fn query_pairs(req: &axum::http::Request<axum::body::Body>) -> Vec<(String, String)> {
    let Some(query) = req.uri().query() else { return Vec::new() };
    let decode = |value: &str| {
        percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .map(|decoded| decoded.replace('+', " "))
            .unwrap_or_else(|_| value.replace('+', " "))
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (decode(key), decode(value)),
            None => (decode(pair), String::new()),
        })
        .collect()
}

fn query_get(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs.iter().filter(|(k, _)| k == key).map(|(_, v)| v.clone()).next()
}

/// `startUpload`: monolithic single-POST (`?digest=`), cross-repo mount
/// (`?mount=&from=`), or a fresh chunked session.
pub async fn start_upload(
    ctx: &RequestCtx,
    image: &str,
    req: &mut axum::extract::Request,
) -> Result<registry::RegistryResponse, RegistryError> {
    let pairs = query_pairs(req);
    let digest_param = query_get(&pairs, "digest").filter(|d| !d.is_empty());
    let mount_param = query_get(&pairs, "mount").filter(|d| !d.is_empty());
    let from_param = query_get(&pairs, "from").filter(|d| !d.is_empty());

    if let Some(mount) = &mount_param {
        if !is_valid_digest(mount) || mount.len() > 256 {
            return Err(digest_error(serde_json::json!({
                "reason": "invalid upload query"
            })));
        }
        if let Some(from) = &from_param
            && (from.is_empty() || from.len() > 512)
        {
            return Err(Errors::name_invalid(Some(serde_json::json!({
                "reason": "invalid upload query"
            }))));
        }
        if let Some(response) =
            try_cross_repository_mount(ctx, image, mount, from_param.as_deref()).await?
        {
            return Ok(response);
        }
    }

    if let Some(digest) = &digest_param {
        if !is_valid_digest(digest) || digest.len() > 256 {
            return Err(digest_error(serde_json::json!({
                "reason": "invalid upload query"
            })));
        }
        let data = body_bytes(req).await?;
        ctx.data
            .store_blob_stream_with_ref(registry::StoreBlobStreamWithRefInput {
                stream: byte_stream_from_bytes(data),
                expected_digest: Some(digest.clone()),
                media_type: Some("application/octet-stream".to_string()),
                kind: "oci_layer".to_string(),
                scope: image.to_string(),
                asset: Some(registry::AssetWriteInput {
                    role: "oci_layer".to_string(),
                    package: None,
                    scope: Some(image.to_string()),
                    path: Some(format!("{image}/blobs/{digest}")),
                    media_type: Some("application/octet-stream".to_string()),
                    size_bytes: None,
                    metadata: None,
                }),
            })
            .await
            .map_err(|err| map_digest_error(err, digest))?;
        return Ok(build_oci_blob_created_response(ctx, image, digest));
    }

    let uuid = uuid::Uuid::new_v4().to_string();
    let key = hooti_core::digest::staging_key(&uuid, "");
    ctx.data
        .upload_session_create(registry::UploadSessionCreate {
            id: uuid.clone(),
            scope: image.to_string(),
            storage_key: key,
            offset_bytes: 0,
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(UPLOAD_TTL_SECS),
        })
        .await?;
    Ok(build_oci_upload_accepted_response(ctx, image, &uuid, 0))
}

/// `uploadStatus`.
pub async fn upload_status(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
) -> Result<registry::RegistryResponse, RegistryError> {
    let parsed_uuid = parse_upload_uuid(uuid)?;
    let session = ctx
        .data
        .upload_session_status(image, &parsed_uuid)
        .await?
        .ok_or_else(|| blob_upload_unknown(serde_json::json!({ "uuid": parsed_uuid })))?;
    if session.state != registry::UploadSessionState::Open {
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "state": session.state
        })));
    }
    if session.expires_at <= chrono::Utc::now() {
        ctx.data.upload_session_abort(image, &parsed_uuid).await?;
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "reason": "expired"
        })));
    }
    Ok(build_oci_upload_status_response(ctx, image, uuid, session.offset_bytes))
}

/// `patchUpload`: append a chunk under the session lock.
pub async fn patch_upload(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
    req: &mut axum::extract::Request,
) -> Result<registry::RegistryResponse, RegistryError> {
    let parsed_uuid = parse_upload_uuid(uuid)?;
    // TS validates the content-range against the locked session's offset; the
    // Rust platform owns that lock inside `upload_session_resume`, so peek at
    // the open session here for the same expected-start semantics.
    let open_session = ctx
        .data
        .upload_session_status(image, &parsed_uuid)
        .await?
        .ok_or_else(|| blob_upload_unknown(serde_json::json!({ "uuid": parsed_uuid })))?;
    if open_session.state != registry::UploadSessionState::Open {
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "state": open_session.state
        })));
    }
    let declared_chunk_length = request_body_length(
        req.headers().get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
        req.headers().get(http::header::CONTENT_RANGE).and_then(|v| v.to_str().ok()),
    );

    let headers = req.headers().clone();
    let data = body_bytes(req).await?;
    let actual_chunk_length = i64::try_from(data.len())
        .map_err(|_| blob_upload_invalid("uploaded chunk is too large", None))?;
    if declared_chunk_length.is_some_and(|length| length != actual_chunk_length) {
        return Err(blob_upload_invalid(
            "uploaded chunk size does not match request headers",
            Some(serde_json::json!({
                "expected": declared_chunk_length,
                "actual": data.len()
            })),
        ));
    }
    let chunk_length = declared_chunk_length.unwrap_or(actual_chunk_length);
    let content_range = headers.get(http::header::CONTENT_RANGE).and_then(|v| v.to_str().ok());
    validate_content_range(content_range, open_session.offset_bytes, chunk_length)?;

    let max_staged = ctx.limits.max_staged_upload_bytes;
    let stream: ByteStream = if data.is_empty() {
        Box::pin(futures::stream::empty())
    } else {
        byte_stream_from_bytes(data)
    };
    let next_offset = open_session
        .offset_bytes
        .checked_add(chunk_length)
        .ok_or_else(|| blob_upload_invalid("upload offset overflow", None))?;
    let offset = ctx
        .data
        .upload_session_resume(image, &parsed_uuid, next_offset, max_staged, stream)
        .await?;
    Ok(build_oci_upload_accepted_response(ctx, image, uuid, offset))
}

/// `putUpload`: finalize the session; the platform assembles staged chunks +
/// trailing body, verifies `?digest=`, and commits the blob ref.
#[expect(
    clippy::too_many_lines,
    reason = "linear resumable upload transaction keeps protocol ordering auditable"
)]
pub async fn put_upload(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
    req: &mut axum::extract::Request,
) -> Result<registry::RegistryResponse, RegistryError> {
    let pairs = query_pairs(req);
    let digest = query_get(&pairs, "digest").filter(|d| !d.is_empty());
    let Some(digest) = digest else {
        return Err(digest_error(serde_json::json!({
            "reason": "missing or invalid digest"
        })));
    };
    if !is_valid_digest(&digest) || digest.len() > 256 {
        return Err(digest_error(serde_json::json!({
            "reason": "missing or invalid digest"
        })));
    }
    let parsed_uuid = parse_upload_uuid(uuid)?;

    let open_session = ctx
        .data
        .upload_session_status(image, &parsed_uuid)
        .await?
        .ok_or_else(|| blob_upload_unknown(serde_json::json!({ "uuid": parsed_uuid })))?;
    if open_session.state != registry::UploadSessionState::Open {
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "state": open_session.state
        })));
    }
    if open_session.expires_at <= chrono::Utc::now() {
        ctx.data.upload_session_abort(image, &parsed_uuid).await?;
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "reason": "expired"
        })));
    }

    let header_chunk_length = request_body_length(
        req.headers().get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
        req.headers().get(http::header::CONTENT_RANGE).and_then(|v| v.to_str().ok()),
    );
    if let Some(header_length) = header_chunk_length {
        validate_content_range(
            req.headers().get(http::header::CONTENT_RANGE).and_then(|v| v.to_str().ok()),
            open_session.offset_bytes,
            header_length,
        )?;
    }
    let data = body_bytes(req).await?;
    if let Some(header_length) = header_chunk_length
        && i64::try_from(data.len()).ok() != Some(header_length)
    {
        return Err(blob_upload_invalid(
            "uploaded chunk size does not match request headers",
            Some(serde_json::json!({
                "expected": header_length,
                "actual": data.len()
            })),
        ));
    }

    #[derive(serde::Deserialize)]
    struct ChunkEntry {
        key: String,
    }
    #[derive(serde::Deserialize)]
    struct ChunkList {
        #[serde(default)]
        chunks: Vec<ChunkEntry>,
    }
    let chunk_keys: Vec<String> = open_session
        .multipart
        .as_deref()
        .and_then(|raw| serde_json::from_str::<ChunkList>(raw).ok())
        .map(|list| list.chunks.into_iter().map(|chunk| chunk.key).collect())
        .unwrap_or_default();
    let mut streams: Vec<ByteStream> = Vec::with_capacity(chunk_keys.len() + 1);
    for key in &chunk_keys {
        streams.push(ctx.data.staging_read_key(key).await?);
    }
    if !data.is_empty() {
        streams.push(byte_stream_from_bytes(data));
    }
    let assembled: ByteStream = Box::pin(futures::stream::iter(streams).flatten());
    let put = ctx
        .data
        .upload_blob_stream(assembled, Some(digest.as_str()))
        .await
        .map_err(|err| map_digest_error(err, &digest))?;

    let completion = ctx
        .data
        .upload_session_complete_chunked(
            image,
            &parsed_uuid,
            registry::ChunkedCompletion::Uploaded {
                put: put.clone(),
                media_type: Some("application/octet-stream".to_string()),
                kind: "oci_layer".to_string(),
                blob_scope: image.to_string(),
                expected_offset_bytes: open_session.offset_bytes,
                expected_multipart: open_session.multipart.clone(),
            },
        )
        .await;
    let stored = match completion {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            ctx.data.discard_uploaded_blob(Some(&put)).await?;
            return Err(blob_upload_unknown(serde_json::json!({ "uuid": parsed_uuid })));
        }
        Err(err) => {
            let _ = ctx.data.discard_uploaded_blob(Some(&put)).await;
            return Err(err);
        }
    };

    // Register the layer as a scannable repository asset.
    ctx.data
        .upsert_asset(registry::AssetUpsertInput {
            digest: digest.clone(),
            role: "oci_layer".to_string(),
            package: None,
            package_version_id: None,
            scope: Some(image.to_string()),
            path: Some(format!("{image}/blobs/{digest}")),
            media_type: Some("application/octet-stream".to_string()),
            size_bytes: Some(stored.size),
            metadata: None,
            scan: Some(registry::ScanTag {
                name: Some(image.to_string()),
                version: Some(digest.clone()),
                media_type: Some("application/octet-stream".to_string()),
            }),
        })
        .await?;

    if !put.deduped {
        ctx.data.discard_uploaded_blob(Some(&put)).await?;
    }
    let _ = ctx.data.staging_delete_key(&open_session.storage_key).await;
    for key in chunk_keys {
        let _ = ctx.data.staging_delete_key(&key).await;
    }
    Ok(build_oci_upload_committed_response(ctx, image, &digest, stored.size))
}

/// `cancelUpload`.
pub async fn cancel_upload(
    ctx: &RequestCtx,
    image: &str,
    uuid: &str,
) -> Result<registry::RegistryResponse, RegistryError> {
    let parsed_uuid = parse_upload_uuid(uuid)?;
    let session = ctx
        .data
        .upload_session_status(image, &parsed_uuid)
        .await?
        .ok_or_else(|| blob_upload_unknown(serde_json::json!({ "uuid": parsed_uuid })))?;
    if session.state != registry::UploadSessionState::Open {
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "state": session.state
        })));
    }
    if session.expires_at <= chrono::Utc::now() {
        ctx.data.upload_session_abort(image, &parsed_uuid).await?;
        return Err(blob_upload_unknown(serde_json::json!({
            "uuid": parsed_uuid,
            "reason": "expired"
        })));
    }
    ctx.data.upload_session_abort(image, &parsed_uuid).await?;
    let mut res = http::Response::new(axum::body::Body::from(Bytes::new()));
    *res.status_mut() = http::StatusCode::NO_CONTENT;
    Ok(res)
}

/// `tryCrossRepositoryMount`: authorize each candidate source repo and
/// create the blob ref in the target image scope.
async fn try_cross_repository_mount(
    ctx: &RequestCtx,
    image: &str,
    mount: &str,
    from: Option<&str>,
) -> Result<Option<registry::RegistryResponse>, RegistryError> {
    let sources = ctx.content.list_mount_sources(mount).await?;
    for source in sources {
        let full = format!("{}/{}", source.mount_path.trim_start_matches("v2/"), source.scope);
        if let Some(from) = from
            && from != full
        {
            continue;
        }
        let resource = types::ResourceRef {
            repository_name: Some(full.clone()),
            org_id: Some(source.org_id.clone()),
            ..types::ResourceRef::system()
        };
        let decision = ctx.authorize_decision(types::Action::Read, Some(resource)).await;
        if decision.allowed {
            let key = registry::ServeBlobRefKey {
                digest: mount.to_string(),
                kind: "oci_layer".to_string(),
                scope: image.to_string(),
            };
            let ensured = ctx.data.ensure_blob_ref(&key).await?;
            ctx.data
                .upsert_asset(registry::AssetUpsertInput {
                    digest: mount.to_string(),
                    role: "oci_layer".to_string(),
                    package: None,
                    package_version_id: None,
                    scope: Some(image.to_string()),
                    path: Some(format!("{image}/blobs/{mount}")),
                    media_type: Some("application/octet-stream".to_string()),
                    size_bytes: Some(ensured.size),
                    metadata: Some(serde_json::json!({ "mountedFrom": full })),
                    scan: Some(registry::ScanTag {
                        name: Some(image.to_string()),
                        version: Some(mount.to_string()),
                        media_type: Some("application/octet-stream".to_string()),
                    }),
                })
                .await?;
            return Ok(Some(build_oci_blob_created_response(ctx, image, mount)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn upload_uuid_parsing() {
        let valid = uuid::Uuid::new_v4().to_string();
        assert!(parse_upload_uuid(&valid).is_ok());
        assert!(parse_upload_uuid("not-a-uuid").is_err());
    }

    #[test]
    fn query_extraction() {
        let req = http::Request::builder()
            .uri("https://reg.test/v2/app/blobs/uploads?digest=sha256%3Aabc&mount=sha256%3Adef&from=acme%2Fsource")
            .body(axum::body::Body::empty())
            .unwrap();
        let pairs = query_pairs(&req);
        assert_eq!(query_get(&pairs, "digest").as_deref(), Some("sha256:abc"));
        assert_eq!(query_get(&pairs, "mount").as_deref(), Some("sha256:def"));
        assert_eq!(query_get(&pairs, "from").as_deref(), Some("acme/source"));
    }

    #[tokio::test]
    async fn body_collection_accumulates_frames() {
        let body = axum::body::Body::from("hello world");
        let mut req = http::Request::builder().uri("https://reg.test/").body(body).unwrap();
        let data = body_bytes(&mut req).await.unwrap_or_else(|e| panic!("body: {e}"));
        assert_eq!(&data[..], b"hello world");
    }
}
