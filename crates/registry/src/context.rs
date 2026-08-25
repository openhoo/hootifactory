//! Per-request service bundles injected into registry plugins.
//!
//! Port of `RegistryRequestContext`/`RegistryAppRouteContext` from
//! `plugin/adapter.ts`, kept infrastructure-free: the data service is an
//! SDK-owned trait ([`DataHandle`]) implemented by `registry-platform`, and
//! authorization/scan/bearer operations arrive as boxed-future closures so
//! this crate never imports db/storage types.
//!
//! Concurrency model: every field is `Clone` (Arc-backed), mirroring how TS
//! passes one shared context object through a request.

#[cfg(test)]
pub use test_support::{test_ctx, test_data_handle, test_repo};

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use types::{Action, Decision, Principal, RegistryAccess, RepoKind, Visibility};

/// A resolved repository row visible to plugins (`ResolvedRepo`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedRepo {
    pub id: String,
    pub org_id: String,
    /// URL-facing repository name (`acme/app`).
    pub name: String,
    pub module_id: String,
    pub kind: RepoKind,
    pub visibility: Visibility,
    /// Org/repo mount path relative to the module segment (`acme/app`).
    pub mount_path: String,
    pub storage_prefix: String,
    pub description: Option<String>,
    /// Module-specific configuration bag (`Record<string, unknown>`).
    pub config: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Runtime knobs injected by the application layer
/// (`limits.maxUploadBytes` / `maxStagedUploadBytes` / `enforcePublicNetwork`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadLimits {
    pub max_upload_bytes: u64,
    pub max_staged_upload_bytes: u64,
    pub enforce_public_network: bool,
}

impl Default for UploadLimits {
    fn default() -> Self {
        // Mirrors createTestRegistryContext defaults; production values come
        // from Env.
        Self {
            max_upload_bytes: 10 * 1024 * 1024,
            max_staged_upload_bytes: 10 * 1024 * 1024,
            enforce_public_network: false,
        }
    }
}

/// `EnqueueScanInput`: register a published artifact and enqueue a scan
/// (no-op when scanning is disabled).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnqueueScanInput {
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

// ---- data-service rows ------------------------------------------------------

/// `RegistryPackageRow`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageRow {
    pub id: String,
    pub org_id: String,
    pub repository_id: String,
    pub name: String,
    pub namespace: Option<String>,
    pub metadata: serde_json::Value,
    pub latest_version: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `RegistryPackageHandle`: identity subset of [`PackageRow`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageHandle {
    pub id: String,
    pub org_id: String,
    pub repository_id: String,
    pub name: String,
}

impl From<&PackageRow> for PackageHandle {
    fn from(row: &PackageRow) -> Self {
        Self {
            id: row.id.clone(),
            org_id: row.org_id.clone(),
            repository_id: row.repository_id.clone(),
            name: row.name.clone(),
        }
    }
}

/// `RegistryPackageVersionRow`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRow {
    pub id: String,
    pub org_id: String,
    pub package_id: String,
    pub version: String,
    /// Single-encoded jsonb metadata (baseline-migration convention).
    pub metadata: serde_json::Value,
    pub size_bytes: i64,
    pub published_by_user_id: Option<String>,
    pub published_by_token_id: Option<String>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `RegistryStoredBlob`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredBlob {
    pub digest: String,
    pub size: i64,
    pub deduped: bool,
    pub ref_created: bool,
    pub blob_ref_id: String,
}

/// `StoreBlobWithRefInput` — bytes variant (streaming stays in platform).
#[derive(Clone)]
pub struct StoreBlobWithRefInput {
    pub data: bytes::Bytes,
    pub media_type: Option<String>,
    pub kind: String,
    pub scope: String,
    pub asset: Option<AssetWriteInput>,
}

/// `FindOrCreatePackageInput`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindOrCreatePackageInput {
    pub name: String,
    pub namespace: Option<String>,
}

/// Scan tags carried alongside version commits / asset writes
/// (`scan?: { name?, version?, mediaType? }`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTag {
    pub name: Option<String>,
    pub version: Option<String>,
    pub media_type: Option<String>,
}

/// `RegistryAssetWriteInput`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AssetWriteInput {
    pub role: String,
    pub package: Option<PackageHandle>,
    pub scope: Option<String>,
    pub path: Option<String>,
    pub media_type: Option<String>,
    pub size_bytes: Option<i64>,
    pub metadata: Option<serde_json::Value>,
}

/// `CommitPackageVersionBlobInput`.
#[derive(Clone, Debug)]
pub struct CommitVersionBlobInput {
    pub stored: StoredBlob,
    pub kind: String,
    pub scope: String,
    pub package: PackageHandle,
    pub version: String,
    pub metadata: serde_json::Value,
    pub size_bytes: i64,
    pub scan: ScanTag,
    pub asset: Option<AssetWriteInput>,
}

/// `commitOrReleaseBlob` outcome: either the created version id or a
/// conflict (the blob ref is released by the callee).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    Created { version_id: String },
    Conflict,
}

/// `RegistryBlobRefInput` key identifying a stored blob reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeBlobRefKey {
    pub digest: String,
    pub kind: String,
    pub scope: String,
}

/// Minimal asset summary needed to serve scoped assets
/// (`assets.findByScope` projection).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetSummary {
    pub digest: String,
    pub media_type: Option<String>,
}

/// Directive handed to [`DataHandle::serve_blob_if_clean`] — the SDK computes
/// the blocked/not-modified responses up front so the platform only decides
/// storage access and streams bytes.
#[derive(Debug)]
pub struct ServeBlobDirective {
    pub digest: String,
    pub content_type: String,
    pub download_filename: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    /// Response served when scan policy blocks the blob
    /// (default: 403 "blocked by scan policy").
    pub blocked_response: crate::RegistryResponse,
    /// Precomputed 304 response when `if-none-match` matched.
    pub not_modified_response: Option<crate::RegistryResponse>,
}

impl std::fmt::Debug for StoreBlobWithRefInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreBlobWithRefInput")
            .field("data_len", &self.data.len())
            .field("media_type", &self.media_type)
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("asset", &self.asset.is_some())
            .finish()
    }
}

/// Error type for [`DataHandle`] operations: platform implementations map
/// infrastructure failures into the shared registry error vocabulary.
pub type DataError = hooti_core::errors::RegistryError;

/// The backend-agnostic registry data-management port — exactly the surface
/// the ported helpers touch (`ctx.data.packages/versions/content/assets`
/// namespaces collapsed into one trait). `registry-platform` provides the
/// real implementation; tests provide fakes.
#[async_trait]
pub trait DataHandle: Send + Sync {
    async fn find_package_by_name(&self, name: &str) -> Result<Option<PackageRow>, DataError>;

    async fn find_or_create_package(
        &self,
        input: &FindOrCreatePackageInput,
    ) -> Result<PackageRow, DataError>;

    async fn find_live_version(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<Option<VersionRow>, DataError>;

    /// Commit the staged blob as a new version, or release its ref on conflict.
    async fn commit_or_release_blob(
        &self,
        input: CommitVersionBlobInput,
    ) -> Result<CommitOutcome, DataError>;

    async fn store_blob_with_ref(
        &self,
        input: StoreBlobWithRefInput,
    ) -> Result<StoredBlob, DataError>;

    async fn blob_ref_exists(&self, key: &ServeBlobRefKey) -> Result<bool, DataError>;

    /// Serve the blob if scan policy allows it; returns whichever of the
    /// precomputed not-modified/blocked/plain responses applies.
    async fn serve_blob_if_clean(
        &self,
        directive: ServeBlobDirective,
    ) -> Result<crate::RegistryResponse, DataError>;

    async fn find_asset_by_scope(
        &self,
        role: &str,
        scope: &str,
    ) -> Result<Option<AssetSummary>, DataError>;
}

// ---- closure seams ----------------------------------------------------------

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Authorize an action against this repo (org boundary + RBAC + scopes);
/// the optional resource narrows beyond the current repo.
pub type AuthorizeFn =
    Arc<dyn Fn(Action, Option<types::ResourceRef>) -> BoxFuture<'static, Decision> + Send + Sync>;

/// Register a published artifact and enqueue a scan.
pub type EnqueueScanFn = Arc<dyn Fn(EnqueueScanInput) -> BoxFuture<'static, ()> + Send + Sync>;

/// Resolve a repository by absolute request path (`None` if none).
pub type ResolveRepositoryFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, Option<ResolvedRepo>> + Send + Sync>;

/// `IssueBearerTokenInput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueBearerTokenInput {
    pub subject: String,
    pub audience: String,
    pub access: Vec<RegistryAccess>,
    pub ttl_seconds: Option<u64>,
}

/// Mint a delegated registry bearer token.
pub type IssueBearerTokenFn =
    Arc<dyn Fn(IssueBearerTokenInput) -> BoxFuture<'static, String> + Send + Sync>;

/// Authorize a principal against an app-route repository resource.
pub type AppAuthorizeFn = Arc<
    dyn Fn(Arc<Principal>, Action, AppRouteResource) -> BoxFuture<'static, Decision> + Send + Sync,
>;

// ---- request contexts -------------------------------------------------------

/// The per-request bundle of shared services injected into repo-mounted
/// registry handlers (`RegistryRequestContext`). Clone-cheap: all fields are
/// Arc-backed or small.
#[derive(Clone)]
pub struct RequestCtx {
    pub repo: ResolvedRepo,
    pub principal: Arc<Principal>,
    /// Request-scoped registry data-management service.
    pub data: Arc<dyn DataHandle>,
    pub limits: UploadLimits,
    /// Absolute public base URL of the registry (no trailing slash).
    pub base_url: String,
    pub authorize: AuthorizeFn,
    pub enqueue_scan: EnqueueScanFn,
    /// Request log span; plugins emit via `tracing` macros.
    pub log: tracing::Span,
}

impl std::fmt::Debug for RequestCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestCtx")
            .field("repo", &self.repo)
            .field("principal", &self.principal)
            .field("limits", &self.limits)
            .field("base_url", &self.base_url)
            .field("log", &self.log.id())
            .finish_non_exhaustive()
    }
}

impl RequestCtx {
    /// Await an authorization decision through the injected seam.
    pub async fn authorize_decision(
        &self,
        action: Action,
        resource: Option<types::ResourceRef>,
    ) -> Decision {
        (self.authorize)(action, resource).await
    }

    /// Enqueue a scan through the injected seam.
    pub async fn enqueue_scan_now(&self, input: EnqueueScanInput) {
        (self.enqueue_scan)(input).await;
    }

    /// True when the caller is unauthenticated.
    pub fn is_anonymous(&self) -> bool {
        self.principal.is_anonymous()
    }
}

/// A repository resource an app-level route authorizes against
/// (`RegistryAppRouteResource`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRouteResource {
    pub org_id: String,
    pub repository_id: String,
    pub repository_name: String,
    pub visibility: Visibility,
}

impl From<&ResolvedRepo> for AppRouteResource {
    fn from(repo: &ResolvedRepo) -> Self {
        Self {
            org_id: repo.org_id.clone(),
            repository_id: repo.id.clone(),
            repository_name: repo.name.clone(),
            visibility: repo.visibility,
        }
    }
}

/// Platform services injected into an app-level (non-repo-mounted) route
/// handler (`RegistryAppRouteContext`): lets a module own protocol-prelude
/// endpoints (e.g. docker `/token`) without importing platform
/// infrastructure.
pub struct AppRouteCtx {
    pub req: crate::RegistryRequest,
    /// Absolute request path of the app route.
    pub path: String,
    /// Raw query string (without `?`), when present.
    pub query: Option<String>,
    pub principal: Arc<Principal>,
    pub base_url: String,
    /// Service name a delegated registry bearer token is audienced to.
    pub registry_service_name: String,
    /// Default TTL (seconds) for issued bearer tokens.
    pub bearer_token_ttl_seconds: u64,
    pub resolve_repository: ResolveRepositoryFn,
    pub authorize: AppAuthorizeFn,
    pub issue_bearer_token: IssueBearerTokenFn,
    pub log: tracing::Span,
}

impl std::fmt::Debug for AppRouteCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppRouteCtx")
            .field("path", &self.path)
            .field("query", &self.query)
            .field("base_url", &self.base_url)
            .field("registry_service_name", &self.registry_service_name)
            .field("bearer_token_ttl_seconds", &self.bearer_token_ttl_seconds)
            .field("log", &self.log.id())
            .finish_non_exhaustive()
    }
}

impl AppRouteCtx {
    /// Rebuild the absolute public URL of the app route
    /// (`base_url + path[+ ?query]`) — the Rust counterpart of the TS `url`
    /// field, composed instead of parsed because the SDK carries no url crate.
    pub fn full_url(&self) -> String {
        match &self.query {
            Some(q) => format!("{}{}?{}", self.base_url, self.path, q),
            None => format!("{}{}", self.base_url, self.path),
        }
    }

    pub fn headers(&self) -> &HeaderMap {
        self.req.headers()
    }

    pub fn method(&self) -> &http::Method {
        self.req.method()
    }
}

/// Body convenience: wrap owned bytes into a plain response with a status.
///
/// Used by default flows (publish success/conflict, block responses); plugin
/// handlers can build richer bodies themselves.
#[cfg(test)]
pub fn response_with_status(
    status: http::StatusCode,
    body: impl Into<axum::body::Body>,
) -> crate::RegistryResponse {
    let mut res = http::Response::new(body.into());
    *res.status_mut() = status;
    res
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Test fixtures mirroring `packages/registry/src/testing/index.ts`,
    //! compiled only for this crate's own tests (auth/helpers modules).

    use super::*;
    use axum::body::Body;
    use http::StatusCode;
    use std::collections::HashMap;
    use std::sync::Mutex;

    pub fn test_repo() -> ResolvedRepo {
        ResolvedRepo {
            id: "repo_1".to_string(),
            org_id: "org_1".to_string(),
            name: "repo".to_string(),
            module_id: "test".to_string(),
            kind: RepoKind::Hosted,
            visibility: Visibility::Private,
            mount_path: "acme/repo".to_string(),
            storage_prefix: "org_1/repo_1".to_string(),
            description: None,
            config: serde_json::json!({}),
            created_at: DateTime::<Utc>::UNIX_EPOCH,
            updated_at: DateTime::<Utc>::UNIX_EPOCH,
        }
    }

    /// In-memory [`DataHandle`] fake recording the calls the helpers make.
    #[derive(Default)]
    pub struct MemData {
        pub packages: Mutex<HashMap<String, PackageRow>>,
        pub versions: Mutex<HashMap<(String, String), VersionRow>>,
        pub assets: Mutex<HashMap<(String, String), AssetSummary>>,
        pub existing_refs: Mutex<Vec<ServeBlobRefKey>>,
        pub store_calls: Mutex<Vec<StoreBlobWithRefInput>>,
        pub commit_calls: Mutex<usize>,
        pub commit_conflict: Mutex<bool>,
        pub serve_calls: Mutex<usize>,
    }

    #[async_trait]
    impl DataHandle for MemData {
        async fn find_package_by_name(&self, name: &str) -> Result<Option<PackageRow>, DataError> {
            Ok(self.packages.lock().expect("mutex").get(name).cloned())
        }

        async fn find_or_create_package(
            &self,
            input: &FindOrCreatePackageInput,
        ) -> Result<PackageRow, DataError> {
            let mut packages = self.packages.lock().expect("mutex");
            if let Some(existing) = packages.get(&input.name) {
                return Ok(existing.clone());
            }
            let row = PackageRow {
                id: format!("pkg_{}", packages.len() + 1),
                org_id: "org_1".to_string(),
                repository_id: "repo_1".to_string(),
                name: input.name.clone(),
                namespace: input.namespace.clone(),
                metadata: serde_json::json!({}),
                latest_version: None,
                created_at: DateTime::<Utc>::UNIX_EPOCH,
                updated_at: DateTime::<Utc>::UNIX_EPOCH,
            };
            packages.insert(input.name.clone(), row.clone());
            Ok(row)
        }

        async fn find_live_version(
            &self,
            package: &PackageHandle,
            version: &str,
        ) -> Result<Option<VersionRow>, DataError> {
            Ok(self
                .versions
                .lock()
                .expect("mutex")
                .get(&(package.name.clone(), version.to_string()))
                .cloned())
        }

        async fn commit_or_release_blob(
            &self,
            _input: CommitVersionBlobInput,
        ) -> Result<CommitOutcome, DataError> {
            *self.commit_calls.lock().expect("mutex") += 1;
            if *self.commit_conflict.lock().expect("mutex") {
                Ok(CommitOutcome::Conflict)
            } else {
                Ok(CommitOutcome::Created { version_id: "ver_1".to_string() })
            }
        }

        async fn store_blob_with_ref(
            &self,
            input: StoreBlobWithRefInput,
        ) -> Result<StoredBlob, DataError> {
            self.store_calls.lock().expect("mutex").push(input);
            Ok(StoredBlob {
                digest: "sha256:abc".to_string(),
                size: 3,
                deduped: false,
                ref_created: true,
                blob_ref_id: "ref_1".to_string(),
            })
        }

        async fn blob_ref_exists(&self, key: &ServeBlobRefKey) -> Result<bool, DataError> {
            Ok(self.existing_refs.lock().expect("mutex").contains(key))
        }

        async fn serve_blob_if_clean(
            &self,
            directive: ServeBlobDirective,
        ) -> Result<crate::RegistryResponse, DataError> {
            *self.serve_calls.lock().expect("mutex") += 1;
            let mut res = http::Response::new(Body::from(directive.digest));
            *res.status_mut() = StatusCode::OK;
            Ok(res)
        }

        async fn find_asset_by_scope(
            &self,
            role: &str,
            scope: &str,
        ) -> Result<Option<AssetSummary>, DataError> {
            Ok(self
                .assets
                .lock()
                .expect("mutex")
                .get(&(role.to_string(), scope.to_string()))
                .cloned())
        }
    }

    pub fn test_data_handle() -> Arc<dyn DataHandle> {
        Arc::new(MemData::default())
    }

    /// `createTestRegistryContext()` equivalent.
    pub fn test_ctx() -> RequestCtx {
        RequestCtx {
            repo: test_repo(),
            principal: Arc::new(Principal::Anonymous),
            data: test_data_handle(),
            limits: UploadLimits::default(),
            base_url: "https://registry.example.test".to_string(),
            authorize: Arc::new(|_action, _resource| Box::pin(async { Decision::ALLOW })),
            enqueue_scan: Arc::new(|_input| Box::pin(async {})),
            log: tracing::Span::none(),
        }
    }
}
