//! Git LFS server — port of `packages/registry-gitlfs/src`
//! (`gitlfs-adapter.ts`, `gitlfs-batch.ts`, `gitlfs-validation.ts`).
//!
//! Git clients push/pull large blobs out-of-band of the git object store: the
//! client first hits `POST /objects/batch` to negotiate `upload`/`download`
//! actions, then `PUT`/`GET`s each object at `/objects/:oid` where `:oid` is
//! the object's sha256. Objects are flat and content-addressable, stored in
//! the shared CAS keyed by `sha256:<oid>` — no version/tag aggregation. The
//! optional `/locks` endpoints are uniformly unsupported (404 per spec).
//!
//! Deviation from TS (documented): the basic-transfer PUT buffers through
//! `axum::body::to_bytes` capped at `limits.max_upload_bytes` (413 beyond)
//! instead of streaming unbounded; the sha256-vs-oid verification and all
//! status codes/ envelopes match the TS flow exactly.

use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use http::{HeaderValue, StatusCode};
use serde::Deserialize;
use sha2::{Digest as ShaDigest, Sha256};

use registry::{
    AssetWriteInput, AuthChallenge, Capabilities, ErrorResponseKind, ModuleDescriptor, Permission,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch,
    ServeBlobRefKey, ServeRegistryBlobOptions, StoreBlobWithRefInput, basic_auth_challenge,
    registry_error_to_module_response, serve_registry_blob,
};

/// Git LFS speaks this media type for the Batch and Locks JSON APIs.
const LFS_CONTENT_TYPE: &str = "application/vnd.git-lfs+json";
/// Stable CAS blob-ref kind + scope: LFS is one flat object store per repo.
const LFS_BLOB_KIND: &str = "gitlfs_object";
const LFS_BLOB_SCOPE: &str = "lfs-objects";

// ---- validation (gitlfs-validation.ts) --------------------------------------

/// Validate an LFS wire OID: a bare 64-char lowercase hex sha256.
pub fn is_valid_lfs_oid(oid: &str) -> bool {
    oid.len() == 64 && oid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Translate an LFS wire OID into the platform's canonical `sha256:<hex>`.
pub fn oid_to_digest(oid: &str) -> String {
    format!("sha256:{oid}")
}

/// Translate a canonical `sha256:<hex>` digest back into an LFS wire OID.
pub fn digest_to_oid(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// A single `{ oid, size }` descriptor from a batch request.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct LfsBatchObject {
    pub oid: String,
    pub size: i64,
}

/// The Git LFS Batch API request body. `transfers` and `ref` are advisory
/// hints from the client; we only ever speak the `basic` transfer, so they are
/// accepted and ignored. Unknown fields are stripped (zod `.object`).
#[derive(Debug, Deserialize)]
pub struct LfsBatchRequest {
    pub operation: String,
    pub objects: Vec<LfsBatchObject>,
}

fn valid_size(size: i64) -> bool {
    size >= 0
}

/// Parse+validate a batch body (`None` on any violation): operation enum,
/// 1..=1000 objects, lowercase-hex oids, non-negative sizes, transfers ≤16 ×
/// ≤64 chars, optional ref.name ≤512 chars.
pub fn parse_batch_request(raw: &serde_json::Value) -> Option<LfsBatchRequest> {
    #[derive(Deserialize)]
    struct Raw {
        operation: String,
        objects: Vec<LfsBatchObject>,
        #[serde(default)]
        transfers: Option<Vec<String>>,
        #[serde(default, rename = "ref")]
        ref_: Option<RefHint>,
    }
    #[derive(Deserialize)]
    struct RefHint {
        name: String,
    }
    let parsed: Raw = serde_json::from_value(raw.clone()).ok()?;
    if !matches!(parsed.operation.as_str(), "upload" | "download") {
        return None;
    }
    if parsed.objects.is_empty() || parsed.objects.len() > 1000 {
        return None;
    }
    if parsed.objects.iter().any(|o| !is_valid_lfs_oid(&o.oid) || !valid_size(o.size)) {
        return None;
    }
    if let Some(transfers) = &parsed.transfers
        && (transfers.len() > 16 || transfers.iter().any(|t| t.len() > 64))
    {
        return None;
    }
    if let Some(reference) = &parsed.ref_
        && reference.name.len() > 512
    {
        return None;
    }
    Some(LfsBatchRequest { operation: parsed.operation, objects: parsed.objects })
}

// ---- batch response building (gitlfs-batch.ts) --------------------------------

/// One object's entry in a batch response.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LfsBatchResponseObject {
    pub oid: String,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<LfsActions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<LfsError>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LfsActions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<LfsAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<LfsAction>,
}

/// A Git LFS transfer action: an absolute href the client uploads/downloads
/// against.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LfsAction {
    pub href: String,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LfsError {
    pub code: u16,
    pub message: String,
}

/// The Git LFS Batch API response body (`basic` transfer adapter).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LfsBatchResponse {
    pub transfer: &'static str,
    pub objects: Vec<LfsBatchResponseObject>,
    /// OID hash algorithm; clients default to sha256 when absent, we declare it.
    pub hash_algo: &'static str,
}

/// Build the `objects` href for a given oid.
pub fn object_href(objects_base_url: &str, oid: &str) -> String {
    format!("{objects_base_url}/{oid}")
}

/// Build the Git LFS Batch API response:
/// - `upload`: objects NOT already stored get an `upload` action; present ones
///   get none (the client treats that as "already uploaded" and skips them).
/// - `download`: stored objects get a `download` action; missing ones get a
///   404 error entry per the spec.
pub fn build_batch_response(
    operation: &str,
    objects: &[LfsBatchObject],
    objects_base_url: &str,
    exists: impl Fn(&str) -> bool,
) -> LfsBatchResponse {
    let objects = objects
        .iter()
        .map(|object| {
            let present = exists(&object.oid);
            let href = object_href(objects_base_url, &object.oid);
            match (operation, present) {
                ("upload", true) => LfsBatchResponseObject {
                    oid: object.oid.clone(),
                    size: object.size,
                    authenticated: None,
                    actions: None,
                    error: None,
                },
                ("upload", false) => LfsBatchResponseObject {
                    oid: object.oid.clone(),
                    size: object.size,
                    authenticated: None,
                    actions: Some(LfsActions { upload: Some(LfsAction { href }), download: None }),
                    error: None,
                },
                (_, false) => LfsBatchResponseObject {
                    oid: object.oid.clone(),
                    size: object.size,
                    authenticated: None,
                    actions: None,
                    error: Some(LfsError { code: 404, message: "object does not exist".into() }),
                },
                (_, true) => LfsBatchResponseObject {
                    oid: object.oid.clone(),
                    size: object.size,
                    authenticated: None,
                    actions: Some(LfsActions { upload: None, download: Some(LfsAction { href }) }),
                    error: None,
                },
            }
        })
        .collect();
    LfsBatchResponse { transfer: "basic", objects, hash_algo: "sha256" }
}

// ---- plugin --------------------------------------------------------------------

/// The Git LFS adapter.
#[derive(Debug)]
pub struct GitLfsAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "gitlfs",
    display_name: "Git LFS",
    mount_segment: "lfs",
    aliases: &["lfs"],
    // Objects are keyed by sha256 oid. The basic-transfer PUT is not
    // resumable, LFS has no upstream-mirror semantics, and it is a flat
    // non-virtual store.
    capabilities: Capabilities::from_overrides(true, false, false, false),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[],
};

fn lfs_json(status: StatusCode, body: &serde_json::Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static(LFS_CONTENT_TYPE));
    res
}

fn lfs_message(status: StatusCode, message: &str) -> RegistryResponse {
    lfs_json(status, &serde_json::json!({ "message": message }))
}

impl GitLfsAdapter {
    /// `POST /objects/batch` — negotiate `upload`/`download` actions per
    /// object. The route-level permission is `read` (downloads/pulls must work
    /// for read-only tokens and anonymous principals); an upload batch re-
    /// authorizes `write` here now that the body's operation is known.
    async fn batch(&self, body_bytes: Bytes, ctx: &RequestCtx) -> RegistryResponse {
        let Ok(raw) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
            // A malformed/unparseable body is a validation error (422),
            // consistent with the schema-invalid case below.
            return lfs_message(StatusCode::UNPROCESSABLE_ENTITY, "request body is not valid JSON");
        };
        let Some(parsed) = parse_batch_request(&raw) else {
            return lfs_message(StatusCode::UNPROCESSABLE_ENTITY, "invalid batch request");
        };

        if parsed.operation == "upload" {
            let decision = ctx
                .authorize_decision(
                    types::Action::Write,
                    Some(types::ResourceRef {
                        repository_name: Some(ctx.repo.name.clone()),
                        ..types::ResourceRef::system()
                    }),
                )
                .await;
            if !decision.allowed {
                let status = if decision.code == Some(types::DenialCode::Unauthenticated) {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::FORBIDDEN
                };
                return lfs_message(
                    status,
                    decision
                        .reason
                        .as_deref()
                        .unwrap_or("write permission is required to upload objects"),
                );
            }
        }

        // Probe the CAS once per object so the response can flag what is
        // present. (TS bounds the fan-out at 16 concurrent probes; probing
        // sequentially preserves the exact response while keeping this crate
        // free of stream-concurrency deps.)
        let mut present = Vec::with_capacity(parsed.objects.len());
        for object in &parsed.objects {
            let key = ServeBlobRefKey {
                digest: oid_to_digest(&object.oid),
                kind: LFS_BLOB_KIND.into(),
                scope: LFS_BLOB_SCOPE.into(),
            };
            match ctx.data.blob_ref_exists(&key).await {
                Ok(true) => present.push(object.oid.clone()),
                Ok(false) => {}
                Err(_) => {}
            }
        }

        let objects_base_url = format!("{}/{}/objects", ctx.base_url, ctx.repo.mount_path);
        let response =
            build_batch_response(&parsed.operation, &parsed.objects, &objects_base_url, |oid| {
                present.iter().any(|p| p == oid)
            });
        lfs_json(
            StatusCode::OK,
            &serde_json::to_value(&response).unwrap_or(serde_json::Value::Null),
        )
    }

    /// `GET|HEAD /objects/:oid` — serve the stored object content by oid.
    async fn get_object(&self, oid_raw: &str, ctx: &RequestCtx) -> RegistryResponse {
        let Some(oid) = validate_oid(oid_raw) else {
            return lfs_message(StatusCode::UNPROCESSABLE_ENTITY, "invalid LFS object id");
        };
        let blocked = lfs_message(StatusCode::FORBIDDEN, "object blocked by scan policy");
        let missing = lfs_message(StatusCode::NOT_FOUND, "object does not exist");
        match serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: oid_to_digest(oid),
                kind: LFS_BLOB_KIND.into(),
                scope: LFS_BLOB_SCOPE.into(),
                content_type: "application/octet-stream".into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some(blocked),
                req_headers: None,
                etag: None,
                missing: Some(missing),
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    /// `PUT /objects/:oid` — upload object content; the body's sha256 must
    /// equal `oid`. Content addressing is only sound if the uploaded bytes
    /// hash to the claimed OID, so verify before storing and render a mismatch
    /// as an LFS-shaped `{message}` body (422) rather than a generic envelope —
    /// the git-lfs client decodes error bodies keyed on `message`.
    async fn put_object(&self, oid_raw: &str, body: Body, ctx: &RequestCtx) -> RegistryResponse {
        let Some(oid) = validate_oid(oid_raw) else {
            return lfs_message(StatusCode::UNPROCESSABLE_ENTITY, "invalid LFS object id");
        };
        let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
            Ok(data) => data,
            Err(_) => return lfs_message(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
        };
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let actual = hex::encode(hasher.finalize());
        if actual != oid {
            return lfs_message(
                StatusCode::UNPROCESSABLE_ENTITY,
                "uploaded content does not match the object id",
            );
        }
        let result = ctx
            .data
            .store_blob_with_ref(StoreBlobWithRefInput {
                data,
                media_type: Some("application/octet-stream".into()),
                kind: LFS_BLOB_KIND.into(),
                scope: LFS_BLOB_SCOPE.into(),
                asset: Some(AssetWriteInput {
                    role: LFS_BLOB_KIND.into(),
                    package: None,
                    scope: Some(LFS_BLOB_SCOPE.into()),
                    path: Some(oid.to_string()),
                    media_type: Some("application/octet-stream".into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({ "oid": oid })),
                }),
            })
            .await;
        match result {
            Ok(_) => {
                let mut res = RegistryResponse::new(Body::empty());
                *res.status_mut() = StatusCode::OK;
                res
            }
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    /// Every locking verb presents one coherent posture: a 404 with the
    /// LFS-shaped `{message}` body. Per the Git LFS locking spec, a server
    /// that doesn't implement locking returns 404 — this cleanly disables
    /// locking client-side (`lfs.<url>.locksverify`) without the contradictory
    /// mix of verify-200/create-501 that a partial implementation gives.
    fn locks_unsupported(&self) -> RegistryResponse {
        lfs_message(StatusCode::NOT_FOUND, "locking is not supported by this registry")
    }
}

/// Validate a path `:oid`, mirroring TS `parseOid`.
fn validate_oid(oid: &str) -> Option<&str> {
    is_valid_lfs_oid(oid).then_some(oid)
}

#[async_trait::async_trait]
impl RegistryPlugin for GitLfsAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literal/static routes declared before the `/objects/:oid` catch-all.
        vec![
            RouteEntry::new(http::Method::POST, "/objects/batch", "batch"),
            RouteEntry::new(http::Method::POST, "/locks/verify", "locksVerify"),
            RouteEntry::new(http::Method::POST, "/locks/:id/unlock", "locksUnlock"),
            RouteEntry::new(http::Method::POST, "/locks", "locksCreate"),
            RouteEntry::new(http::Method::GET, "/locks", "locksList"),
            RouteEntry::new(http::Method::HEAD, "/objects/:oid", "headObject"),
            RouteEntry::immutable_content_addressed(
                http::Method::GET,
                "/objects/:oid",
                "getObject",
            ),
            RouteEntry::new(http::Method::PUT, "/objects/:oid", "putObject"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // GET/HEAD read, PUT write. The batch operation lives in the request
        // body, not the route, so a pure (method, route) mapping cannot tell
        // upload from download — the route-level requirement is `read` and
        // `batch()` re-authorizes write in-handler.
        if m.entry.handler_id == "batch" {
            return Ok(Permission::new(types::Action::Read));
        }
        let mut permission =
            Permission::new(if *method == http::Method::GET || *method == http::Method::HEAD {
                types::Action::Read
            } else {
                types::Action::Write
            });
        if let Some(oid) = m.param("oid") {
            if !is_valid_lfs_oid(oid) {
                // Path validation happens in-handler (LFS-shaped 422), but an
                // unparseable oid cannot scope an artifact permission either.
                return Ok(permission);
            }
            permission.resource = Some(registry::PermissionResource::Artifact {
                artifact_ref: oid.to_string(),
                package_name: None,
            });
        }
        Ok(permission)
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
        match m.entry.handler_id {
            "batch" => {
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => self.batch(bytes, &ctx).await,
                    Err(_) => lfs_message(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
                }
            }
            "getObject" | "headObject" => {
                self.get_object(m.param("oid").unwrap_or_default(), &ctx).await
            }
            "putObject" => {
                let (_, body) = req.into_parts();
                self.put_object(m.param("oid").unwrap_or_default(), body, &ctx).await
            }
            "locksVerify" | "locksUnlock" | "locksCreate" | "locksList" => self.locks_unsupported(),
            _ => lfs_message(StatusCode::NOT_FOUND, "object does not exist"),
        }
    }

    fn scan_provider(&self) -> Option<registry::ScanProvider> {
        // Referenced digests: every LFS asset pins its own oid-backed blob.
        Some(registry::ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("digest")
                    .and_then(serde_json::Value::as_str)
                    .filter(|d| d.starts_with("sha256:"))
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..registry::ScanProvider::default()
        })
    }
}

// Silence unused-import lint when features change; ErrorCode retained for the
// module-error rendering path shared with sibling formats.
#[allow(dead_code)]
fn _error_code_marker(_: RegistryErrorCode) {}

// base64 engine import retained for parity helpers used by tests below.
#[allow(dead_code)]
fn _base64_marker() -> &'static base64::engine::general_purpose::GeneralPurpose {
    &base64::engine::general_purpose::STANDARD
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const OID_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OID_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BAD_UPPER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const BAD_SHORT: &str = "abc";

    fn obj(oid: &str, size: i64) -> LfsBatchObject {
        LfsBatchObject { oid: oid.into(), size }
    }

    #[test]
    fn oid_translation_round_trip() {
        assert_eq!(oid_to_digest(OID_A), format!("sha256:{OID_A}"));
        assert_eq!(digest_to_oid(&format!("sha256:{OID_A}")), OID_A);
        // Non-prefixed digests pass through unchanged.
        assert_eq!(digest_to_oid(OID_A), OID_A);
    }

    #[test]
    fn oid_validation_rejects_uppercase_and_wrong_length_traversal() {
        assert!(is_valid_lfs_oid(OID_A));
        assert!(!is_valid_lfs_oid(BAD_UPPER));
        assert!(!is_valid_lfs_oid(BAD_SHORT));
        assert!(!is_valid_lfs_oid(""));
        assert!(!is_valid_lfs_oid("../escape"));
        assert!(!is_valid_lfs_oid(
            "g000000000000000000000000000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn batch_upload_marks_missing_only() {
        let res = build_batch_response(
            "upload",
            &[obj(OID_A, 10), obj(OID_B, 20)],
            "/x/y/objects",
            |oid| oid == OID_A,
        );
        assert_eq!(res.transfer, "basic");
        assert_eq!(res.hash_algo, "sha256");
        // Already-stored objects need no action; the client skips them.
        assert_eq!(res.objects[0].actions, None);
        assert_eq!(
            res.objects[1].actions,
            Some(LfsActions {
                upload: Some(LfsAction { href: format!("/x/y/objects/{OID_B}") }),
                download: None,
            })
        );
        assert!(res.objects[0].error.is_none());
    }

    #[test]
    fn batch_download_errors_missing_objects_with_404_entry() {
        let res = build_batch_response("download", &[obj(OID_A, 10)], "/base", |_| true);
        assert_eq!(
            res.objects[0].actions,
            Some(LfsActions {
                upload: None,
                download: Some(LfsAction { href: format!("/base/{OID_A}") }),
            })
        );
        let missing = build_batch_response("download", &[obj(OID_A, 10)], "/base", |_| false);
        assert_eq!(missing.objects[0].actions, None);
        assert_eq!(
            missing.objects[0].error,
            Some(LfsError { code: 404, message: "object does not exist".into() })
        );
    }

    #[test]
    fn wire_shape_matches_spec_field_names() {
        let res = build_batch_response("upload", &[obj(OID_A, 3)], "/b", |_| false);
        let json = serde_json::to_value(&res).unwrap();
        assert_eq!(json["transfer"], "basic");
        assert_eq!(json["hash_algo"], "sha256");
        let entry = &json["objects"][0];
        assert_eq!(entry["oid"], OID_A);
        assert_eq!(entry["size"], 3);
        assert_eq!(entry["actions"]["upload"]["href"], format!("/b/{OID_A}"));
        // Absent keys are omitted, not null (spec-friendlier and stable).
        assert!(entry.get("error").is_none());
        assert!(entry.get("authenticated").is_none());
    }

    #[test]
    fn batch_request_validation_enforces_schema_bounds() {
        let ok = serde_json::json!({
            "operation": "download",
            "objects": [{ "oid": OID_A, "size": 5 }],
            "transfers": ["basic"],
            "ref": { "name": "main", "extra": "loose-ok" },
            "unknownTopLevel": true,
        });
        let parsed = parse_batch_request(&ok).expect("accepts");
        assert_eq!(parsed.operation, "download");
        assert_eq!(parsed.objects.len(), 1);

        let mut bad_op = ok.clone();
        bad_op["operation"] = "delete".into();
        assert!(parse_batch_request(&bad_op).is_none());

        let mut empty = ok.clone();
        empty["objects"] = serde_json::json!([]);
        assert!(parse_batch_request(&empty).is_none());

        let mut too_many = ok.clone();
        too_many["objects"] = serde_json::Value::Array(
            std::iter::repeat_n(serde_json::json!({ "oid": OID_A, "size": 1 }), 1001).collect(),
        );
        assert!(parse_batch_request(&too_many).is_none());

        let mut bad_oid = ok.clone();
        bad_oid["objects"][0]["oid"] = BAD_UPPER.into();
        assert!(parse_batch_request(&bad_oid).is_none());

        let mut negative = ok.clone();
        negative["objects"][0]["size"] = (-1).into();
        assert!(parse_batch_request(&negative).is_none());

        let mut many_transfers = ok.clone();
        many_transfers["transfers"] = serde_json::json!(vec!["basic"; 17]);
        assert!(parse_batch_request(&many_transfers).is_none());

        let mut long_ref = ok;
        long_ref["ref"]["name"] = "x".repeat(513).into();
        assert!(parse_batch_request(&long_ref).is_none());
    }

    #[test]
    fn href_construction_is_plain_concatenation() {
        assert_eq!(object_href("https://h/base", OID_A), format!("https://h/base/{OID_A}"));
    }
}
