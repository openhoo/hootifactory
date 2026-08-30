//! Response and publish helpers shared by registry plugins.
//!
//! Port of the relevant parts of `plugin/helpers.ts`: ETag responses,
//! blob/asset/version serving, immutable-version publish with the
//! version-conflict flow, cache-control derivation, and sha1 etag hashing.
//! Blob streaming decisions stay behind [`RegistryData::serve_blob_if_clean`];
//! this module computes conditions and composes directives.

pub mod tar;

use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError};
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde_json::Value;
use sha1::{Digest as ShaDigest, Sha1};
use std::sync::Arc;

use crate::RegistryResponse;
use crate::context::{
    AssetSummary, CommitOutcome, CommitVersionBlobInput, DataError, PackageRow, RequestCtx,
    ServeBlobDirective, ServeBlobRefKey, StoreBlobWithRefInput, StoredBlob, VersionRow,
};

// ---- hashing / etags --------------------------------------------------------

fn sha1_hex(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(40);
    for byte in digest {
        out.push(char::from_digit(u32::from(byte) >> 4, 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte) & 0xf, 16).unwrap_or('0'));
    }
    out
}

/// `sha1hexText`.
pub fn sha1_hex_text(data: &str) -> String {
    sha1_hex(data.as_bytes())
}

/// `sha1hexBytes`.
pub fn sha1_hex_bytes(data: &[u8]) -> String {
    sha1_hex(data)
}

/// `textEtag`: quoted lowercase sha1 of the text.
pub fn text_etag(body: &str) -> String {
    format!("\"{}\"", sha1_hex_text(body))
}

/// `bytesEtag`.
pub fn bytes_etag(body: &[u8]) -> String {
    format!("\"{}\"", sha1_hex_bytes(body))
}

/// `ifNoneMatch`: true when the header matches `*`, the strong etag, or its
/// weak form; absent header → false.
pub fn if_none_match(headers: &HeaderMap, etag: &str) -> bool {
    match headers.get(http::header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        None => false,
        Some(header) => header.split(',').any(|v| {
            let v = v.trim();
            v == "*" || v == etag || v == format!("W/{etag}")
        }),
    }
}

const DEFAULT_JSON_HEADERS: [(&str, &str); 1] =
    [("content-type", "application/json; charset=utf-8")];

fn apply_headers(response: &mut RegistryResponse, headers: &[(&str, &str)]) {
    let map = response.headers_mut();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(*name), HeaderValue::from_str(value)) {
            map.insert(name, value);
        }
    }
}

/// `responseWithEtag`: 304 when `if-none-match` matched, else 200 carrying
/// the merged headers + etag.
pub fn response_with_etag(
    req_headers: &HeaderMap,
    body: Bytes,
    headers: &[(&str, &str)],
    etag: &str,
) -> RegistryResponse {
    if if_none_match(req_headers, etag) {
        let mut res = http::Response::new(axum::body::Body::empty());
        *res.status_mut() = StatusCode::NOT_MODIFIED;
        apply_headers(&mut res, &[("etag", etag)]);
        return res;
    }
    let mut res = http::Response::new(axum::body::Body::from(body));
    let mut merged: Vec<(&str, &str)> = headers.to_vec();
    merged.push(("etag", etag));
    apply_headers(&mut res, &merged);
    res
}

/// `textResponseWithEtag` (etag defaults to the body hash).
pub fn text_response_with_etag(
    req_headers: &HeaderMap,
    body: &str,
    headers: &[(&str, &str)],
) -> RegistryResponse {
    response_with_etag(
        req_headers,
        Bytes::copy_from_slice(body.as_bytes()),
        headers,
        &text_etag(body),
    )
}

/// `jsonResponseWithEtag` with the default JSON content-type headers
/// (`application/json; charset=utf-8`).
pub fn json_response_with_etag(req_headers: &HeaderMap, body: &Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    text_response_with_etag(req_headers, &text, &DEFAULT_JSON_HEADERS)
}

/// `jsonResponseWithEtag` with extra headers replacing the defaults.
pub fn json_response_with_etag_and(
    req_headers: &HeaderMap,
    body: &Value,
    headers: &[(&str, &str)],
) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    text_response_with_etag(req_headers, &text, headers)
}

/// `bytesResponseWithEtag`; pass `None` to default the etag to the body hash.
pub fn bytes_response_with_etag(
    req_headers: &HeaderMap,
    body: &[u8],
    headers: &[(&str, &str)],
    etag: Option<&str>,
) -> RegistryResponse {
    let etag = etag.map_or_else(|| bytes_etag(body), str::to_string);
    response_with_etag(req_headers, Bytes::copy_from_slice(body), headers, &etag)
}

// ---- blob / asset / version serving -----------------------------------------

/// Default block response factory target (`blockedByScanPolicy`).
pub fn blocked_by_scan_policy() -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::from("blocked by scan policy"));
    *res.status_mut() = StatusCode::FORBIDDEN;
    res
}

fn etag_not_modified(etag: &str) -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = StatusCode::NOT_MODIFIED;
    apply_headers(&mut res, &[("etag", etag)]);
    res
}

/// Options for [`serve_registry_blob`] (`ServeRegistryBlobOptions`). Closure
/// fields from TS become precomputed values or selector enums so the SDK
/// stays object-safe without generic soup at call sites.
pub struct ServeRegistryBlobOptions {
    pub digest: String,
    /// Blob-ref kind (`RegistryBlobRefKind`).
    pub kind: String,
    pub scope: String,
    /// Content type of the served blob. Asset/version serving may leave this
    /// EMPTY to derive it (`asset.mediaType ?? octet-stream` / per-version
    /// selector); [`serve_registry_blob`] forwards it to the data service.
    pub content_type: String,
    /// Filename for the forced attachment disposition (defaults to digest).
    pub download_filename: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    /// Response served when scan policy blocks the blob (default:
    /// [`blocked_by_scan_policy`]).
    pub blocked: Option<RegistryResponse>,
    /// The incoming request's headers, enabling default 304 handling when
    /// combined with `etag`.
    pub req_headers: Option<HeaderMap>,
    pub etag: Option<String>,
    /// Caller-supplied missing response; when absent, serving a missing blob
    /// throws `Errors.notFound()` → returned as `Err`.
    pub missing: Option<RegistryResponse>,
}

impl std::fmt::Debug for ServeRegistryBlobOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeRegistryBlobOptions")
            .field("digest", &self.digest)
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("content_type", &self.content_type)
            .finish_non_exhaustive()
    }
}

/// `serveRegistryBlob`: verify the blob ref exists, then delegate the actual
/// byte streaming to the data service with precomputed conditional/blocked
/// responses.
pub async fn serve_registry_blob(
    ctx: &RequestCtx,
    opts: ServeRegistryBlobOptions,
) -> Result<RegistryResponse, RegistryError> {
    let mut opts = opts;
    let key = ServeBlobRefKey {
        digest: opts.digest.clone(),
        kind: opts.kind.clone(),
        scope: opts.scope.clone(),
    };
    if !ctx.data.blob_ref_exists(&key).await.map_err(map_data_error)? {
        return missing_or_not_found(opts.missing.take());
    }
    // Default not-modified handling mirrors TS: only when both req + etag are
    // present does the helper own the conditional check.
    let not_modified = opts.etag.as_ref().and_then(|etag| {
        opts.req_headers
            .as_ref()
            .map(|headers| if_none_match(headers, etag))
            .filter(|matched| *matched)
            .map(|_| etag_not_modified(etag))
    });
    let mut extra_headers = opts.extra_headers.clone();
    if let Some(etag) = &opts.etag {
        extra_headers.push(("etag".to_string(), etag.clone()));
    }
    ctx.data
        .serve_blob_if_clean(ServeBlobDirective {
            digest: opts.digest,
            content_type: opts.content_type,
            download_filename: opts.download_filename,
            byte_range: None,
            extra_headers,
            blocked_response: opts.blocked.unwrap_or_else(blocked_by_scan_policy),
            not_modified_response: not_modified,
        })
        .await
        .map_err(map_data_error)
}

fn map_data_error(err: DataError) -> RegistryError {
    err
}

/// Resolve a scoped asset then serve it (`serveAssetBlob`). Callers leave
/// `opts.content_type` empty to adopt `asset.mediaType ?? octet-stream`.
pub async fn serve_asset_blob(
    ctx: &RequestCtx,
    role: &str,
    scope: &str,
    mut opts: ServeRegistryBlobOptions,
) -> Result<RegistryResponse, RegistryError> {
    let missing = opts.missing.take();
    let Some(AssetSummary { digest, media_type }) =
        ctx.data.find_asset_by_scope(role, scope).await.map_err(map_data_error)?
    else {
        return missing_or_not_found(missing);
    };
    opts.digest = digest;
    if opts.content_type.is_empty() {
        opts.content_type = media_type.unwrap_or_else(|| "application/octet-stream".to_string());
    }
    serve_registry_blob(ctx, opts).await
}

/// Metadata-driven selector closure shared by [`BlobSelector`].
type SelectFn<M, T> = Arc<dyn Fn(&PackageRow, &VersionRow, &M) -> T + Send + Sync>;

/// Digest derivation closure used by [`ServeVersionBlobOptions`].
type VersionDigestFn<M> = Arc<dyn Fn(&PackageRow, &VersionRow, &M) -> Option<String> + Send + Sync>;

/// Value-or-selector used by version blob options (`contentType` /
/// `downloadFilename` unions).
pub enum BlobSelector<M, T> {
    Value(T),
    Select(SelectFn<M, T>),
}

impl<M, T: Clone> Clone for BlobSelector<M, T> {
    fn clone(&self) -> Self {
        match self {
            BlobSelector::Value(v) => BlobSelector::Value(v.clone()),
            BlobSelector::Select(f) => BlobSelector::Select(Arc::clone(f)),
        }
    }
}

impl<M, T: std::fmt::Debug> std::fmt::Debug for BlobSelector<M, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlobSelector::Value(value) => f.debug_tuple("Value").field(value).finish(),
            BlobSelector::Select(_) => f.debug_tuple("Select").field(&"<fn>").finish(),
        }
    }
}

impl<M, T> BlobSelector<M, T> {
    fn resolve(&self, pkg: &PackageRow, row: &VersionRow, metadata: &M) -> Option<T>
    where
        T: Clone,
    {
        match self {
            BlobSelector::Value(v) => Some(v.clone()),
            BlobSelector::Select(f) => Some(f(pkg, row, metadata)),
        }
    }
}

/// `ServeVersionBlobOptions`. Generic over the parsed metadata type; the
/// digest closure decides which stored artifact backs this version.
pub struct ServeVersionBlobOptions<M> {
    pub name: String,
    pub version: String,
    pub digest: VersionDigestFn<M>,
    pub parse_metadata: Option<Arc<dyn Fn(Value) -> Option<M> + Send + Sync>>,
    pub content_type: BlobSelector<M, String>,
    pub download_filename: Option<BlobSelector<M, String>>,
    /// Everything else shared with plain blob serving.
    pub common: ServeBlobCommonOptions,
}

impl<M> std::fmt::Debug for ServeVersionBlobOptions<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeVersionBlobOptions")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("digest", &"<fn>")
            .field("parse_metadata", &self.parse_metadata.as_ref().map(|_| "<fn>"))
            .field("content_type", &self.content_type)
            .field("download_filename", &self.download_filename)
            .field("common", &self.common)
            .finish()
    }
}

/// The subset of [`ServeRegistryBlobOptions`] carried through version
/// serving (digest/content-type/download-filename are derived per version).
#[derive(Debug, Default)]
pub struct ServeBlobCommonOptions {
    pub kind: String,
    pub scope: String,
    pub extra_headers: Vec<(String, String)>,
    pub blocked: Option<RegistryResponse>,
    pub req_headers: Option<HeaderMap>,
    pub etag: Option<String>,
    pub missing: Option<RegistryResponse>,
}

/// `serveVersionBlob`: resolve package → live version → parsed metadata →
/// digest, then serve like any other blob.
fn missing_or_not_found(
    missing: Option<RegistryResponse>,
) -> Result<RegistryResponse, RegistryError> {
    match missing {
        Some(res) => Ok(res),
        None => Err(Errors::not_found(None)),
    }
}

/// `serveVersionBlob`: resolve package → live version → parsed metadata →
/// digest, then serve like any other blob.
pub async fn serve_version_blob<M: Send + Sync + serde::de::DeserializeOwned + 'static>(
    ctx: &RequestCtx,
    mut opts: ServeVersionBlobOptions<M>,
) -> Result<RegistryResponse, RegistryError> {
    let Some(pkg) = ctx
        .data
        .find_package_by_name(ctx.repo.org_id.as_str(), ctx.repo.id.as_str(), &opts.name)
        .await
        .map_err(map_data_error)?
    else {
        return missing_or_not_found(opts.common.missing.take());
    };
    let handle = crate::context::PackageHandle::from(&pkg);
    let Some(row) =
        ctx.data.find_live_version(&handle, &opts.version).await.map_err(map_data_error)?
    else {
        return missing_or_not_found(opts.common.missing.take());
    };
    let metadata = match &opts.parse_metadata {
        Some(parse) => parse(row.metadata.clone()),
        None => serde_json::from_value::<M>(row.metadata.clone()).ok(),
    };
    let Some(metadata) = metadata else {
        return missing_or_not_found(opts.common.missing.take());
    };
    let Some(digest) = (opts.digest)(&pkg, &row, &metadata) else {
        return missing_or_not_found(opts.common.missing.take());
    };
    let Some(content_type) = opts.content_type.resolve(&pkg, &row, &metadata) else {
        return missing_or_not_found(opts.common.missing.take());
    };
    let download_filename =
        opts.download_filename.as_ref().and_then(|f| f.resolve(&pkg, &row, &metadata));

    serve_registry_blob(
        ctx,
        ServeRegistryBlobOptions {
            digest,
            kind: opts.common.kind,
            scope: opts.common.scope,
            content_type,
            download_filename,
            extra_headers: opts.common.extra_headers,
            blocked: opts.common.blocked,
            req_headers: opts.common.req_headers,
            etag: opts.common.etag,
            missing: opts.common.missing,
        },
    )
    .await
}

// ---- immutable version publishing -------------------------------------------

/// New-package coordinates (`package: { name, namespace? }`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewPackageRef {
    pub name: String,
    pub namespace: Option<String>,
}

type VersionConflictFn =
    Arc<dyn Fn(&PackageRow) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

type MetadataFn = Arc<dyn Fn(&StoredBlob) -> Value + Send + Sync>;
type AssetFn = Arc<dyn Fn(&StoredBlob) -> Option<crate::context::AssetWriteInput> + Send + Sync>;
type ConflictResponseFn = Arc<
    dyn Fn(&PackageRow) -> Pin<Box<dyn Future<Output = RegistryResponse> + Send>> + Send + Sync,
>;
type SuccessResponseFn = Arc<
    dyn Fn(&PublishSuccess) -> Pin<Box<dyn Future<Output = RegistryResponse> + Send>> + Send + Sync,
>;

use std::future::Future;
use std::pin::Pin;

/// Input for [`publish_immutable_version_blob`]
/// (`PublishImmutableVersionBlobInput`).
#[derive(Clone)]
pub struct PublishImmutableVersionBlobInput {
    pub package: NewPackageRef,
    pub version: String,
    pub blob: StoreBlobWithRefInput,
    /// Blob-ref kind.
    pub kind: String,
    pub scope: String,
    /// Derive the version metadata from the stored blob.
    pub metadata_fn: MetadataFn,
    pub size_bytes: i64,
    pub scan: crate::context::ScanTag,
    pub asset_fn: Option<AssetFn>,
    /// Optional early-exit predicate consulted BEFORE storing the blob
    /// (e.g. checking whether the version already exists).
    pub version_conflict: Option<VersionConflictFn>,
}

impl std::fmt::Debug for PublishImmutableVersionBlobInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishImmutableVersionBlobInput")
            .field("package", &self.package)
            .field("version", &self.version)
            .field("blob", &self.blob)
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("metadata_fn", &"<fn>")
            .field("size_bytes", &self.size_bytes)
            .field("scan", &self.scan)
            .field("asset_fn", &self.asset_fn.as_ref().map(|_| "<fn>"))
            .field("version_conflict", &self.version_conflict.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

/// Success arm of the publish outcome.
#[derive(Clone, Debug)]
pub struct PublishSuccess {
    pub pkg: PackageRow,
    pub stored: StoredBlob,
    pub version_id: String,
}

/// `PublishImmutableVersionBlobResult`.
#[derive(Clone, Debug)]
pub enum PublishVersionBlobOutcome {
    Success(PublishSuccess),
    Conflict { pkg: PackageRow },
}

/// `publishImmutableVersionBlob`: find-or-create the package, honor an early
/// conflict verdict, store the blob with a ref, commit the version (or
/// release the ref on conflict).
pub async fn publish_immutable_version_blob(
    ctx: &RequestCtx,
    input: PublishImmutableVersionBlobInput,
) -> Result<PublishVersionBlobOutcome, RegistryError> {
    let pkg = ctx
        .data
        .find_or_create_package(&crate::context::FindOrCreatePackageInput {
            name: input.package.name.clone(),
            namespace: input.package.namespace.clone(),
        })
        .await
        .map_err(map_data_error)?;

    if let Some(conflict_check) = &input.version_conflict
        && conflict_check(&pkg).await
    {
        return Ok(PublishVersionBlobOutcome::Conflict { pkg });
    }

    let stored = ctx.data.store_blob_with_ref(input.blob).await.map_err(map_data_error)?;
    let metadata = (input.metadata_fn)(&stored);
    let asset = input.asset_fn.as_ref().and_then(|f| f(&stored));
    let outcome = ctx
        .data
        .commit_or_release_blob(CommitVersionBlobInput {
            stored: stored.clone(),
            kind: input.kind,
            scope: input.scope,
            package: crate::context::PackageHandle::from(&pkg),
            version: input.version,
            metadata,
            size_bytes: input.size_bytes,
            scan: input.scan,
            asset,
        })
        .await
        .map_err(map_data_error)?;
    match outcome {
        CommitOutcome::Created { version_id } => {
            Ok(PublishVersionBlobOutcome::Success(PublishSuccess { pkg, stored, version_id }))
        }
        CommitOutcome::Conflict => Ok(PublishVersionBlobOutcome::Conflict { pkg }),
    }
}

/// `publishImmutableVersionBlobResponse`: run the publish flow and render the
/// HTTP response, defaulting to
/// - success → 201 `{"ok":true}`
/// - conflict → 409 `{"error":"version already exists"}`
///
/// Both arms can be overridden via the input's `success_response` /
/// `conflict_response` closures.
pub async fn publish_immutable_version_blob_response(
    ctx: &RequestCtx,
    input: PublishImmutableVersionBlobInput,
    success_response: Option<SuccessResponseFn>,
    conflict_response: Option<ConflictResponseFn>,
) -> Result<RegistryResponse, RegistryError> {
    match publish_immutable_version_blob(ctx, input).await? {
        PublishVersionBlobOutcome::Success(success) => match success_response {
            Some(f) => Ok(f(&success).await),
            None => {
                Ok(json_status_response(StatusCode::CREATED, serde_json::json!({ "ok": true })))
            }
        },
        PublishVersionBlobOutcome::Conflict { pkg } => match conflict_response {
            Some(f) => Ok(f(&pkg).await),
            None => Ok(json_status_response(
                StatusCode::CONFLICT,
                serde_json::json!({ "error": "version already exists" }),
            )),
        },
    }
}
fn json_status_response(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

// ---- cache control ----------------------------------------------------------

/// `immutableRegistryBlobCacheControl`: public caching only for anonymous
/// principals on public repos.
pub fn immutable_registry_blob_cache_control(
    repo: &crate::context::ResolvedRepo,
    principal: &types::Principal,
) -> &'static str {
    if repo.visibility == types::Visibility::Public && principal.is_anonymous() {
        "public, max-age=31536000, immutable"
    } else {
        "private, max-age=31536000, immutable"
    }
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{
        PackageRow, VersionRow,
        test_support::{MemData, test_ctx, test_repo},
    };
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::collections::HashMap;
    use types::Principal;

    async fn body_json(res: RegistryResponse) -> Value {
        let bytes = BodyExt::collect(res.into_body()).await.expect("buffer").to_bytes();
        serde_json::from_slice(&bytes).expect("json")
    }

    async fn body_text(res: RegistryResponse) -> String {
        let bytes = BodyExt::collect(res.into_body()).await.expect("buffer").to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn sha1_hex_matches_known_vectors() {
        assert_eq!(sha1_hex_text("hello"), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d");
        assert_eq!(sha1_hex_text("hello"), sha1_hex_bytes(b"hello"));
        assert_ne!(sha1_hex_text("world"), sha1_hex_text("hello"));
        assert_eq!(text_etag("hello"), "\"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d\"");
    }

    #[test]
    fn if_none_match_handles_weak_strong_and_star() {
        let etag = text_etag("body");
        let empty = HeaderMap::new();
        assert!(!if_none_match(&empty, &etag));

        let build = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(http::header::IF_NONE_MATCH, HeaderValue::from_str(v).unwrap());
            h
        };
        assert!(if_none_match(&build(&etag), &etag));
        assert!(if_none_match(&build(&format!("W/{etag}")), &etag));
        assert!(if_none_match(&build("*"), &etag));
        assert!(!if_none_match(&build("\"other\", W/\"another\""), &etag));
    }

    #[test]
    fn etag_responses_emit_validators_and_304_conditionals() {
        let first =
            text_response_with_etag(&HeaderMap::new(), "hello", &[("content-type", "text/plain")]);
        assert_eq!(first.status(), StatusCode::OK);
        let etag = first.headers().get(http::header::ETAG).unwrap().to_str().unwrap().to_string();
        assert_eq!(first.headers().get(CONTENT_TYPE).unwrap(), "text/plain");

        let mut conditional = HeaderMap::new();
        conditional.insert(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_str(&format!("W/{etag}")).unwrap(),
        );
        let cached =
            text_response_with_etag(&conditional, "hello", &[("content-type", "text/plain")]);
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers().get(http::header::ETAG).unwrap(), etag.as_str());
    }

    #[tokio::test]
    async fn json_response_with_etag_serializes_value() {
        let res = json_response_with_etag(&HeaderMap::new(), &serde_json::json!({"ok": true}));
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "application/json; charset=utf-8");
        assert_eq!(body_json(res).await["ok"], true);
    }

    #[test]
    fn immutable_cache_control_is_public_only_for_anonymous_public() {
        let mut repo = test_repo();
        repo.visibility = types::Visibility::Private;
        assert_eq!(
            immutable_registry_blob_cache_control(&repo, &Principal::Anonymous),
            "private, max-age=31536000, immutable"
        );
        repo.visibility = types::Visibility::Public;
        assert_eq!(
            immutable_registry_blob_cache_control(&repo, &Principal::Anonymous),
            "public, max-age=31536000, immutable"
        );
        // Authenticated principal → private even on a public repo.
        let token = Principal::RegistryToken { subject: "user_1".to_string(), access: Vec::new() };
        assert_eq!(
            immutable_registry_blob_cache_control(&repo, &token),
            "private, max-age=31536000, immutable"
        );
    }

    /// Context whose data fake is preloaded for publish/serve flows.
    struct Fixture {
        ctx: RequestCtx,
        mem: Arc<MemData>,
    }

    impl Fixture {
        fn new() -> Self {
            let mem = Arc::new(MemData::default());
            let mut ctx = test_ctx();
            ctx.data = mem.clone();
            Self { ctx, mem }
        }
    }

    fn sample_version(pkg: &PackageRow) -> VersionRow {
        VersionRow {
            id: "ver_1".into(),
            org_id: pkg.org_id.clone(),
            package_id: pkg.id.clone(),
            version: "1.0.0".into(),
            metadata: serde_json::json!({"digest": "sha256:abc"}),
            size_bytes: 3,
            published_by_user_id: None,
            published_by_token_id: None,
            deleted_at: None,
            created_at: chrono::DateTime::UNIX_EPOCH,
            updated_at: chrono::DateTime::UNIX_EPOCH,
        }
    }

    fn blob_input() -> StoreBlobWithRefInput {
        StoreBlobWithRefInput {
            data: Bytes::from_static(b"abc"),
            media_type: Some("application/gzip".into()),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
            asset: None,
        }
    }

    #[tokio::test]
    async fn serve_registry_blob_missing_ref_yields_missing_response_or_not_found() {
        let fx = Fixture::new();

        // Default missing → Errors.notFound() (404 NOT_FOUND envelope).
        let err = serve_registry_blob(
            &fx.ctx,
            ServeRegistryBlobOptions {
                digest: "sha256:x".into(),
                content_type: "application/gzip".into(),
                kind: "tarball".into(),
                scope: "s".into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);

        // Caller-supplied missing response wins.
        let custom = crate::context::response_with_status(StatusCode::GONE, Body::from("gone"));
        let res = serve_registry_blob(
            &fx.ctx,
            ServeRegistryBlobOptions {
                digest: "sha256:x".into(),
                content_type: String::new(),
                kind: "tarball".into(),
                scope: "s".into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: None,
                etag: None,
                missing: Some(custom),
            },
        )
        .await
        .unwrap();
        assert_eq!(res.status(), StatusCode::GONE);
    }

    #[tokio::test]
    async fn serve_registry_blob_delegates_clean_blobs_to_the_data_service() {
        let fx = Fixture::new();
        fx.mem.existing_refs.lock().unwrap().push(ServeBlobRefKey {
            digest: "sha256:abc".into(),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
        });

        let mut req_headers = HeaderMap::new();
        let etag = "\"e-tag\"";
        req_headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_str(etag).unwrap());
        let res = serve_registry_blob(
            &fx.ctx,
            ServeRegistryBlobOptions {
                digest: "sha256:abc".into(),
                content_type: "application/gzip".into(),
                kind: "tarball".into(),
                scope: "left-pad@1.0.0".into(),
                download_filename: Some("left-pad.tgz".into()),
                extra_headers: vec![],
                blocked: None,
                req_headers: Some(req_headers),
                etag: Some(etag.to_string()),
                missing: None,
            },
        )
        .await
        .unwrap();
        // The fake serves a 200 with the digest; the point is delegation.
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(*fx.mem.serve_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn serve_asset_blob_resolves_scope_before_serving() {
        let fx = Fixture::new();
        fx.mem.assets.lock().unwrap().insert(
            ("readme".to_string(), "left-pad".to_string()),
            AssetSummary { digest: "sha256:asset".into(), media_type: None },
        );
        fx.mem.existing_refs.lock().unwrap().push(ServeBlobRefKey {
            digest: "sha256:asset".into(),
            kind: "asset".into(),
            scope: "left-pad".into(),
        });

        let res = serve_asset_blob(
            &fx.ctx,
            "readme",
            "left-pad",
            ServeRegistryBlobOptions {
                digest: String::new(),
                content_type: String::new(), // derive from asset (→ octet-stream)
                kind: "asset".into(),
                scope: "left-pad".into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        .unwrap_err_or_status()
        .await;
        assert_eq!(res, http::StatusCode::OK);
    }

    trait ErrOrStatus {
        async fn unwrap_err_or_status(self) -> http::StatusCode;
    }
    impl ErrOrStatus for Result<RegistryResponse, RegistryError> {
        async fn unwrap_err_or_status(self) -> http::StatusCode {
            match self {
                Ok(res) => res.status(),
                Err(err) => err.status,
            }
        }
    }

    #[tokio::test]
    async fn serve_version_blob_resolves_pkg_version_metadata_then_digest() {
        let fx = Fixture::new();
        let pkg = fx
            .ctx
            .data
            .find_or_create_package(&crate::context::FindOrCreatePackageInput {
                name: "left-pad".into(),
                namespace: None,
            })
            .await
            .unwrap();
        let version = sample_version(&pkg);
        fx.mem
            .versions
            .lock()
            .unwrap()
            .insert(("left-pad".to_string(), "1.0.0".to_string()), version);
        fx.mem.existing_refs.lock().unwrap().push(ServeBlobRefKey {
            digest: "sha256:abc".into(),
            kind: "tarball".into(),
            scope: "*".into(),
        });

        let opts =
            || ServeVersionBlobOptions::<String> {
                name: "left-pad".into(),
                version: "1.0.0".into(),
                digest: Arc::new(|_pkg, _row, meta: &String| {
                    if meta == "sha256:abc" { Some("sha256:abc".into()) } else { None }
                }),
                parse_metadata: Some(Arc::new(|v: Value| {
                    v.get("digest").and_then(|d| d.as_str()).map(str::to_string)
                })),
                content_type: BlobSelector::Value("application/gzip".into()),
                download_filename: Some(BlobSelector::Select(Arc::new(|pkg, row, _m| {
                    format!("{}/{}.tgz", pkg.name, row.version)
                }))),
                common: ServeBlobCommonOptions {
                    kind: "tarball".into(),
                    scope: "*".into(),
                    ..Default::default()
                },
            };

        // Happy path.
        let res = serve_version_blob(&fx.ctx, opts()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Unknown version → notFound.
        let mut bad = opts();
        bad.version = "missing".into();
        let err = serve_version_blob(&fx.ctx, bad).await.unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);

        // Digest selector declining → notFound.
        let mut no_digest = opts();
        no_digest.digest = Arc::new(|_, _, _| None);
        let err = serve_version_blob(&fx.ctx, no_digest).await.unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn publish_immutable_blob_conflict_via_predicate_skips_store() {
        let fx = Fixture::new();
        let input = PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: "left-pad".into(), namespace: None },
            version: "1.0.0".into(),
            blob: blob_input(),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
            metadata_fn: Arc::new(|stored| serde_json::json!({ "digest": stored.digest })),
            size_bytes: 3,
            scan: Default::default(),
            asset_fn: None,
            version_conflict: Some(Arc::new(|_pkg: &PackageRow| Box::pin(async { true }))),
        };
        let outcome = publish_immutable_version_blob(&fx.ctx, input).await.unwrap();
        match outcome {
            PublishVersionBlobOutcome::Conflict { .. } => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        // The blob must not be stored when the version already exists.
        assert_eq!(fx.mem.store_calls.lock().unwrap().len(), 0);
        assert_eq!(*fx.mem.commit_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn publish_immutable_blob_commit_conflict_releases_to_conflict_outcome() {
        let fx = Fixture::new();
        *fx.mem.commit_conflict.lock().unwrap() = true;
        let input = PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: "left-pad".into(), namespace: None },
            version: "1.0.0".into(),
            blob: blob_input(),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
            metadata_fn: Arc::new(|_| serde_json::json!({})),
            size_bytes: 3,
            scan: Default::default(),
            asset_fn: None,
            version_conflict: None,
        };
        match publish_immutable_version_blob(&fx.ctx, input).await.unwrap() {
            PublishVersionBlobOutcome::Conflict { .. } => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        assert_eq!(fx.mem.store_calls.lock().unwrap().len(), 1);
        assert_eq!(*fx.mem.commit_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn publish_response_defaults_success_and_conflict_shapes() {
        let fx = Fixture::new();
        let base_input = || PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: "left-pad".into(), namespace: None },
            version: "1.0.0".into(),
            blob: blob_input(),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
            metadata_fn: Arc::new(|_| serde_json::json!({})),
            size_bytes: 3,
            scan: Default::default(),
            asset_fn: None,
            version_conflict: None,
        };

        // Success default: 201 {"ok":true}.
        let res = publish_immutable_version_blob_response(&fx.ctx, base_input(), None, None)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(body_json(res).await["ok"], true);

        // Conflict default: 409 {"error":"version already exists"}.
        *fx.mem.commit_conflict.lock().unwrap() = true;
        let res = publish_immutable_version_blob_response(&fx.ctx, base_input(), None, None)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        assert_eq!(body_json(res).await["error"], "version already exists");
    }

    #[tokio::test]
    async fn publish_response_honors_custom_overrides() {
        let fx = Fixture::new();
        let input = PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: "left-pad".into(), namespace: None },
            version: "1.0.0".into(),
            blob: blob_input(),
            kind: "tarball".into(),
            scope: "left-pad@1.0.0".into(),
            metadata_fn: Arc::new(|_| serde_json::json!({})),
            size_bytes: 3,
            scan: Default::default(),
            asset_fn: None,
            version_conflict: None,
        };
        let success_override: SuccessResponseFn = Arc::new(|success: &PublishSuccess| {
            let version_id = success.version_id.clone();
            Box::pin(async move {
                crate::context::response_with_status(StatusCode::CREATED, Body::from(version_id))
            })
        });
        let res =
            publish_immutable_version_blob_response(&fx.ctx, input, Some(success_override), None)
                .await
                .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(body_text(res).await, "ver_1");
    }

    // Keep unused imports referenced (HashMap used by MemData type surface).
    #[allow(dead_code)]
    fn touch(_: &HashMap<String, String>) {}
}
