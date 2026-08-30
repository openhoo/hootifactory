//! Per-request service bundles injected into registry plugins.
//!
//! Port of `RegistryRequestContext`/`RegistryAppRouteContext` from
//! `plugin/adapter.ts`, kept infrastructure-free: the data service is an
//! SDK-owned trait ([`RegistryData`]) implemented by `registry-platform`, and
//! authorization/scan/bearer operations arrive as boxed-future closures so
//! this crate never imports db/storage types.
//!
//! Concurrency model: every field is `Clone` (Arc-backed), mirroring how TS
//! passes one shared context object through a request.

//! # Frozen data-surface contracts — `REGISTRY_DATA_V1` + `REGISTRY_CONTENT_V1`
//! (2026-08-26)
//!
//! [`RegistryData`] is the frozen general-purpose seam the platform
//! implementation and all format adapters code against. It mirrors the
//! op-for-op surface of `createRegistryDataService` in
//! `packages/registry-platform/src/runtime/data-service.ts` (packages /
//! versions / tags / content / assets namespaces plus upstream resolution).
//! [`OciContentStore`] is the second frozen seam (`REGISTRY_CONTENT_V1`): the
//! OCI-manifest/tag/mount namespace of `RegistryContentStore`
//! (`packages/registry/src/plugin/data.ts`), implemented by
//! `content/manifest-store.ts`; upload-session/staging ops stay on
//! [`RegistryData`]. Fixed adaptations from TypeScript:
//! - drizzle rows become owned structs exposing only caller-read fields
//! - generic `versions.patch<T>(cb)` becomes a boxed closure returning
//!   [`PatchDecision`] whose `result` travels as `serde_json::Value`
//! - TS `Map` / `Record` returns become `std::collections::BTreeMap` or
//!   deterministic ordered vecs
//! - byte payloads cross as [`ByteStream`] / `bytes::Bytes`; no storage types
//!
//! Downstream tasks MUST reference `REGISTRY_DATA_V1` / `REGISTRY_CONTENT_V1`
//! rather than re-deriving shapes from the TypeScript sources.

#[cfg(test)]
pub use test_support::{test_content_handle, test_ctx, test_data_handle, test_repo};

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::stream::BoxStream;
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

/// Directive handed to [`RegistryData::serve_blob_if_clean`] — the SDK computes
/// the blocked/not-modified responses up front so the platform only decides
/// storage access and streams bytes.
#[derive(Debug)]
pub struct ServeBlobDirective {
    pub digest: String,
    pub content_type: String,
    pub download_filename: Option<String>,
    /// Inclusive byte range for a partial response.
    pub byte_range: Option<(i64, i64)>,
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

/// Error type for [`RegistryData`] operations: platform implementations map
/// infrastructure failures into the shared registry error vocabulary.
pub type DataError = hooti_core::errors::RegistryError;

/// A byte payload crossing the data seam (`ReadableStream<Uint8Array>` in TS).
pub type ByteStream = BoxStream<'static, Result<Bytes, DataError>>;

// ---- widened data-service rows (REGISTRY_DATA_V1) ---------------------------

/// `PackageNameRow` (`packages/queries.ts`) — `packages.list_names` projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageName {
    pub name: String,
}

/// `PackageSearchResult` (`packages/queries.ts`); rows reuse [`PackageHandle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageSearchResult {
    pub packages: Vec<PackageHandle>,
    pub total: i64,
}

/// Options for live-version listings (`{ orderByCreated?, limit? }` in
/// `packages/queries.ts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListVersionsOpts {
    /// `orderByCreated: "desc"` when `true`; deterministic asc otherwise.
    pub order_created_desc: bool,
    pub limit: Option<i64>,
}

/// `RegistryPackageVersionRow` digest-fan-in projection: what retention sweeps
/// and scan dependency graphs extract CAS digests from (`metadata`) plus the
/// size/id needed for quota and outbox work (`packages/queries.ts`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionDigest {
    pub id: String,
    pub version: String,
    pub size_bytes: i64,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// `PackageVersionFingerprintRow` (`packages/queries.ts`) — cheap change probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionFingerprint {
    pub version: String,
    pub updated_at: DateTime<Utc>,
}

/// `PackageSearchVersionRow` (`packages/queries.ts`) — search packument entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchVersion {
    pub package_id: String,
    pub version: String,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// `VersionPublisherRow` (`packages/queries.ts`); `login` is `users.username`,
/// `name` is `users.display_name`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Publisher {
    pub id: String,
    pub login: String,
    pub name: Option<String>,
}

/// `versionTags` row projection (`packages/queries.ts` dist-tag reads).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagEntry {
    pub tag: String,
    pub version: String,
}

/// Desired tag state for [`RegistryData::replace_tags`] — TS
/// `Map<tag, { version, versionId }>` (`replaceDistTags` input).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagReplacement {
    pub tag: String,
    pub version: String,
    pub version_id: String,
}

/// `PatchPackageVersionRow` (`packages/queries.ts`) — FOR-UPDATE-locked view
/// handed to the [`RegistryData::patch_package_version`] callback.
#[derive(Clone, Debug, PartialEq)]
pub struct PatchVersionRow {
    pub id: String,
    pub metadata: serde_json::Value,
    pub deleted_at: Option<DateTime<Utc>>,
}

/// The conditional write half of a patch decision (`patched.update` in TS).
#[derive(Clone, Debug, PartialEq)]
pub struct PatchUpdate {
    pub metadata: serde_json::Value,
    pub size_bytes: Option<i64>,
}

/// What a [`RegistryData::patch_package_version`] closure decides under lock:
/// optionally write new metadata/size, and always produce a result value
/// (TS generic `T`, serialized — adapters decode their own shape back).
#[derive(Debug)]
pub struct PatchDecision {
    pub update: Option<PatchUpdate>,
    pub result: serde_json::Value,
}

/// Shared create/upsert body for package versions
/// (`createPackageVersion` / `upsertPackageVersion` opts in
/// `packages/versions.ts`; publisher identity comes from the request ctx).
#[derive(Clone, Debug, PartialEq)]
pub struct VersionWriteInput {
    pub package: PackageHandle,
    pub version: String,
    pub metadata: serde_json::Value,
    pub size_bytes: i64,
}

/// Blob payload of `upsertPackageVersionWithBlobRef` (`packages/versions.ts`).
#[derive(Clone, Debug)]
pub struct VersionBlobInput {
    pub data: Bytes,
    pub media_type: Option<String>,
    pub kind: String,
    pub scope: String,
    /// Asset ref replaced by this write (`previousDigest`).
    pub previous_digest: Option<String>,
    /// Optional asset row attached to the resulting package version.
    pub asset: Option<AssetWriteInput>,
}

/// `upsertPackageVersionWithBlobRef` opts (`packages/versions.ts`).
#[derive(Clone, Debug)]
pub struct UpsertVersionBlobInput {
    pub package: PackageHandle,
    pub version: String,
    pub metadata: serde_json::Value,
    pub size_bytes: i64,
    pub scan: Option<ScanTag>,
    pub blob: VersionBlobInput,
}

/// `{ stored, versionId }` returned by `upsertPackageVersionWithBlobRef`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertVersionBlobOutcome {
    pub stored: StoredBlob,
    pub version_id: String,
}

/// `BlobPutResult` (`content/blobs.ts`) — raw staged put before a blob ref.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPut {
    pub digest: String,
    pub size: i64,
    pub deduped: bool,
}

/// `EnsuredBlobRef` (`content/blobs.ts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnsuredBlobRef {
    pub digest: String,
    pub size: i64,
    pub ref_created: bool,
    pub blob_ref_id: String,
}

/// `getBlobRef` info projection (`content/blobs.ts`
/// `RegistryReferencedBlob` minus its streaming closures — byte access goes
/// through [`RegistryData::serve_blob_if_clean`] or the staging ops).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobRefInfo {
    pub digest: String,
    pub kind: String,
    pub scope: String,
    pub size_bytes: i64,
}

/// Storage `BlobStat` mirror for [`RegistryData::staging_stat_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedBlobStat {
    pub size: u64,
    pub etag: Option<String>,
}

/// `Upstream` + parsed credentials (`repositories/upstreams.ts`). `priority`
/// is exposed even though `loadUpstream` already picks the lowest one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Upstream {
    pub url: String,
    pub priority: i32,
    pub cache_ttl_seconds: i64,
    pub credentials: Option<UpstreamCredentials>,
}

/// `UpstreamCredentials` (`repositories/upstreams.ts`): basic-auth pair from
/// the upstream jsonb column. NEVER log or trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamCredentials {
    pub username: String,
    pub password: String,
}

/// `upload_state` enum (`uploadSessions.state`): open → completed | aborted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadSessionState {
    Open,
    Completed,
    Aborted,
}

/// `uploadSessions` row (`db/schema/storage.ts`) as consumed by the OCI upload
/// flows (`registry-oci/src/oci-uploads.ts`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadSession {
    pub uuid: String,
    pub scope: String,
    pub storage_key: String,
    pub offset_bytes: i64,
    pub state: UploadSessionState,
    /// S3 multipart upload id + collected chunk list, when streaming layers.
    pub multipart: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `createContentUploadSession` opts (`content/upload-sessions.ts`).
#[derive(Clone, Debug, PartialEq)]
pub struct UploadSessionCreate {
    pub id: String,
    pub scope: String,
    pub storage_key: String,
    pub offset_bytes: i64,
    pub expires_at: DateTime<Utc>,
}

/// Finalization mode of [`RegistryData::upload_session_complete_chunked`]:
/// commit an uploaded blob ref only when the locked session still matches the
/// snapshot assembled by the caller, or record an explicit offset.
#[derive(Debug)]
pub enum ChunkedCompletion {
    Uploaded {
        put: BlobPut,
        media_type: Option<String>,
        kind: String,
        blob_scope: String,
        expected_offset_bytes: i64,
        expected_multipart: Option<String>,
    },
    FinalizeOffset {
        offset_bytes: i64,
    },
}

/// `upsertRegistryAsset` input (`assets/assets.ts`):
/// `RegistryAssetWriteInput & { digest }` plus the optional scan outbox tag.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AssetUpsertInput {
    pub digest: String,
    pub role: String,
    pub package: Option<PackageHandle>,
    pub package_version_id: Option<String>,
    pub scope: Option<String>,
    pub path: Option<String>,
    pub media_type: Option<String>,
    pub size_bytes: Option<i64>,
    pub metadata: Option<serde_json::Value>,
    pub scan: Option<ScanTag>,
}

impl std::fmt::Debug for StoreBlobStreamWithRefInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreBlobStreamWithRefInput")
            .field("expected_digest", &self.expected_digest)
            .field("media_type", &self.media_type)
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("asset", &self.asset.is_some())
            .finish_non_exhaustive()
    }
}

/// Streaming variant of [`StoreBlobWithRefInput`] (`StoreBlobStreamWithRefInput`
/// in `content/blobs.ts`).
pub struct StoreBlobStreamWithRefInput {
    pub stream: ByteStream,
    pub expected_digest: Option<String>,
    pub media_type: Option<String>,
    pub kind: String,
    pub scope: String,
    pub asset: Option<AssetWriteInput>,
}

// ---- OCI content seam (REGISTRY_CONTENT_V1) ---------------------------------

/// `RegistryManifestHandle` (`plugin/data.ts`) — identity of a committed
/// content manifest; returned by [`OciContentStore::commit_manifest`] and
/// accepted by the delete/replace ops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestHandle {
    pub id: String,
    pub repository_id: String,
    pub digest: String,
}

/// `RegistryManifestRow` (`contentManifests.$inferSelect`, projected in
/// `plugin/data.ts`) — caller-read manifest fields only; `raw` crosses as
/// [`Bytes`] instead of a drizzle string column. The identity fields exist so
/// the docker delete path can build a [`ManifestHandle`] straight off the
/// resolved row (the data-service impl keys deletes on `manifest.id`).
#[derive(Clone, PartialEq)]
pub struct ManifestRecord {
    /// `contentManifests.id`.
    pub id: String,
    /// `repositoryId`.
    pub repository_id: String,
    pub digest: String,
    /// `mediaType`.
    pub media_type: String,
    /// `artifactType` (absent for plain image manifests).
    pub artifact_type: Option<String>,
    /// `subjectDigest` (referrer manifests only).
    pub subject_digest: Option<String>,
    /// Raw manifest bytes as stored.
    pub raw: Bytes,
    /// `sizeBytes`.
    pub size: i64,
    /// `configDigest` (image manifests).
    pub config_digest: Option<String>,
}

impl std::fmt::Debug for ManifestRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestRecord")
            .field("id", &self.id)
            .field("repository_id", &self.repository_id)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .field("artifact_type", &self.artifact_type)
            .field("subject_digest", &self.subject_digest)
            .field("raw_len", &self.raw.len())
            .field("size", &self.size)
            .field("config_digest", &self.config_digest)
            .finish()
    }
}

/// `RegistryManifestRawRow` (`plugin/data.ts`, `ContentManifestRawRow`) —
/// digest+bytes projection for sweeps that re-serve raw manifest bodies.
#[derive(Clone, PartialEq)]
pub struct ManifestRawRecord {
    pub digest: String,
    pub raw: Bytes,
}

impl std::fmt::Debug for ManifestRawRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestRawRecord")
            .field("digest", &self.digest)
            .field("raw_len", &self.raw.len())
            .finish()
    }
}

/// `contentTags` row projection (`ContentTagRow` joined to its manifest):
/// one package-scoped tag pointing at a manifest digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentTagEntry {
    pub tag: String,
    pub manifest_digest: String,
}

/// `RegistryTagListOptions` (`plugin/data.ts`) — lexicographic continuation
/// pagination shared by version and content tag listings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentTagListOptions {
    /// Return tags strictly after this one.
    pub last: Option<String>,
    /// Maximum page entries; `truncated` reports when more exist.
    pub page_size: Option<i64>,
}

/// `RegistryTagListPage` (`plugin/data.ts`), ordered by tag.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentTagPage {
    pub tags: Vec<String>,
    pub truncated: bool,
}

/// `RegistryMountSourceRow` (`plugin/data.ts`; query in
/// `content/upload-sessions.ts`) — a repository whose blob refs already hold
/// the digest, i.e. a cross-repository mount candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountSource {
    pub org_id: String,
    /// Repository id.
    pub id: String,
    /// Repository mount path; docker consumers strip the leading `v2/`.
    pub mount_path: String,
    pub visibility: Visibility,
    /// Blob-ref scope; `<mount_path minus v2/>/<scope>` composes the full path.
    pub scope: String,
}

/// `{ scope, digests }` parameter shape shared by
/// [`OciContentStore::list_existing_blob_ref_digests`] and the commit-time
/// blob re-assertion (`blobDigests` of `commitManifest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopedDigests {
    pub scope: String,
    pub digests: Vec<String>,
}

/// Input of [`OciContentStore::commit_manifest`] — TS `commitManifest` opts:
/// the upsert payload ([`ManifestRecord`], field set of
/// `UpsertContentManifestInput`; its `id`/`repository_id` are ignored on
/// write — the store assigns them and the repo comes from `package`), tags to
/// (re)point at it, and optionally the blob digests re-asserted inside the
/// commit transaction.
#[derive(Clone)]
pub struct CommitManifestInput {
    pub package: PackageHandle,
    /// Tags to point at the committed manifest (upsert per `(package, tag)`).
    pub tags: Vec<String>,
    pub manifest: ManifestRecord,
    /// When set, every digest must exist as a blob ref under `scope` or the
    /// commit fails (`manifestBlobUnknown`).
    pub blob_digests: Option<ScopedDigests>,
}

impl std::fmt::Debug for CommitManifestInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitManifestInput")
            .field("package", &self.package)
            .field("tags", &self.tags)
            .field("manifest", &self.manifest)
            .field("blob_digests", &self.blob_digests)
            .finish()
    }
}

/// The backend-agnostic OCI content-addressable port — the frozen
/// `REGISTRY_CONTENT_V1` seam mirroring the manifest/tag/mount namespace of
/// `RegistryContentStore` (`plugin/data.ts`), implemented by
/// `content/manifest-store.ts` (mount listing lives in
/// `content/upload-sessions.ts`). Scoping conventions:
///
/// - **Request-scoped ops** (the per-request impl captures org/repo):
///   `commit_manifest`, `resolve_manifest`, `delete_manifest_if_unassociated`,
///   `list_subject_manifests`, `list_live_manifests_for_package`,
///   `list_mount_sources`.
/// - **Explicit-id ops** usable outside a single request (GC sweeps, quota
///   reconciliation): everything keyed by [`PackageHandle`], plus
///   `list_existing_blob_ref_digests` / `replace_manifest_blob_refs`, which
///   take their scope explicitly.
///
/// Only meaningful for modules declaring `capabilities.contentAddressable`;
/// other modules have no manifest/tag rows and must not call in here.
/// `registry-platform` provides the real implementation; tests provide fakes.
#[async_trait]
pub trait OciContentStore: Send + Sync {
    /// Atomically upsert a manifest and (re)point its tags in one transaction
    /// so a concurrent unassociated-delete cannot cascade-remove a
    /// just-created tag (`commitContentManifest`).
    async fn commit_manifest(
        &self,
        input: CommitManifestInput,
    ) -> Result<ManifestHandle, DataError>;

    /// Resolve a tag name or `sha256:` digest reference to a manifest; `None`
    /// when unknown (`resolveContentManifest`). Digest references match
    /// package-scoped tags first, then any live manifest of the repository.
    async fn resolve_manifest(
        &self,
        package: &PackageHandle,
        reference: &str,
    ) -> Result<Option<ManifestRecord>, DataError>;

    /// Content-tag listing backing the docker `/tags/list` endpoint
    /// (`listContentTags`), ordered by tag.
    async fn list_content_tags(
        &self,
        package: &PackageHandle,
        opts: ContentTagListOptions,
    ) -> Result<ContentTagPage, DataError>;

    /// Manifests whose subject is `subject_digest` (referrer listing;
    /// `listContentSubjectManifests`).
    async fn list_subject_manifests(
        &self,
        subject_digest: &str,
    ) -> Result<Vec<ManifestRecord>, DataError>;

    /// Which of `digests` exist as content manifests under `package`
    /// (`listExistingContentManifestDigests`); input order preserved.
    async fn list_existing_manifest_digests(
        &self,
        package: &PackageHandle,
        digests: &[String],
    ) -> Result<Vec<String>, DataError>;

    /// Which of `digests` exist as blob refs under `scope`
    /// (`listExistingContentBlobRefDigests`); input order preserved.
    async fn list_existing_blob_ref_digests(
        &self,
        scope: &str,
        digests: &[String],
    ) -> Result<Vec<String>, DataError>;

    /// Manifest digests under `package` currently referencing blob `digest`
    /// (`listContentManifestDigestsReferencingBlob`), sorted.
    async fn list_manifest_digests_referencing_blob(
        &self,
        package: &PackageHandle,
        digest: &str,
    ) -> Result<Vec<String>, DataError>;

    /// Drop every content tag pointing at `manifest` under `package`
    /// (`deleteContentTagsForManifest`).
    async fn delete_tags_for_manifest(
        &self,
        package: &PackageHandle,
        manifest: &ManifestHandle,
    ) -> Result<(), DataError>;

    /// Delete one content tag regardless of which manifest it points at
    /// (`deleteContentTag`, TS `RegistryContentStore.deleteTag`);
    /// `Ok(false)` when the tag does not exist. Distinct from
    /// [`RegistryData::delete_tag`], which targets version dist-tags.
    async fn delete_tag(&self, package: &PackageHandle, tag: &str) -> Result<bool, DataError>;

    /// Delete the manifest row unless an association (tag or live version
    /// metadata) still pins it; `Ok(false)` means it stayed
    /// (`deleteContentManifestIfUnassociated`).
    async fn delete_manifest_if_unassociated(
        &self,
        manifest: &ManifestHandle,
        digest: &str,
    ) -> Result<bool, DataError>;

    /// Digest+bytes projection of the manifests still live for `package` —
    /// tagged, or referenced by a live version's metadata
    /// (`listLiveContentManifestsForPackage`).
    async fn list_live_manifests_for_package(
        &self,
        package: &PackageHandle,
    ) -> Result<Vec<ManifestRawRecord>, DataError>;

    /// Repositories whose blob refs hold `digest` — cross-repo mount
    /// candidates (`listMountSources` in `content/upload-sessions.ts`).
    async fn list_mount_sources(&self, digest: &str) -> Result<Vec<MountSource>, DataError>;

    /// Replace the blob-ref set recorded for `manifest` (push completion;
    /// `replaceContentManifestBlobRefs`).
    async fn replace_manifest_blob_refs(
        &self,
        package: &PackageHandle,
        manifest: &ManifestHandle,
        digests: &[String],
    ) -> Result<(), DataError>;
}

/// The backend-agnostic registry data-management port — the frozen
/// `REGISTRY_DATA_V1` seam mirroring `createRegistryDataService`
/// (`data-service.ts`). Scoping conventions:
///
/// - **Request-scoped ops** (the per-request impl captures org/repo/storage):
///   `find_or_create_package`, everything under content/staging/upload
///   sessions/assets, `serve_blob_if_clean`.
/// - **Explicit-id ops** usable outside a single request (scan worker sweeps,
///   retention, dependency graphs): `find_package_by_name(org_id,
///   repository_id, ..)`, all `list_*`/`search_packages`, `resolve_upstream`.
/// - Versions/tags take a self-contained [`PackageHandle`].
///
/// `registry-platform` provides the real implementation; tests provide fakes.
#[async_trait]
pub trait RegistryData: Send + Sync {
    // ---- packages ----------------------------------------------------------

    /// `packages.findByName` (`findPackageByName`), widened to explicit ids so
    /// non-request callers can use it. Includes soft-deleted packages.
    async fn find_package_by_name(
        &self,
        org_id: &str,
        repository_id: &str,
        name: &str,
    ) -> Result<Option<PackageRow>, DataError>;

    async fn find_or_create_package(
        &self,
        input: &FindOrCreatePackageInput,
    ) -> Result<PackageRow, DataError>;

    /// `packages.listNames` widened with search/pagination for index pages
    /// (base query: `listRepositoryPackageNames`, ordered by name).
    async fn list_package_names(
        &self,
        repository_id: &str,
        query: Option<&str>,
        limit: Option<i64>,
        offset: i64,
    ) -> Result<Vec<PackageName>, DataError>;

    /// `packages.list` (`listRepositoryPackages`), ordered by name.
    async fn list_packages(&self, repository_id: &str) -> Result<Vec<PackageHandle>, DataError>;

    /// `packages.search` (`searchRepositoryPackages`), ordered by name+id.
    async fn search_packages(
        &self,
        repository_id: &str,
        text: &str,
        from: i64,
        size: i64,
    ) -> Result<PackageSearchResult, DataError>;

    // ---- versions ----------------------------------------------------------

    /// `versions.find` — includes soft-deleted versions.
    async fn find_version(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<Option<VersionRow>, DataError>;

    async fn find_live_version(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<Option<VersionRow>, DataError>;

    /// `versions.exists` — any row regardless of `deleted_at`.
    async fn version_exists(
        &self,
        package: &PackageHandle,
        version: &str,
    ) -> Result<bool, DataError>;

    /// `versions.listNames` (`listPackageVersionNames`, unordered).
    async fn list_version_names(&self, package: &PackageHandle) -> Result<Vec<String>, DataError>;

    /// `versions.listLive` — deterministic total order (created_at + id tiebreak).
    async fn list_live_versions(
        &self,
        package: &PackageHandle,
        opts: ListVersionsOpts,
    ) -> Result<Vec<VersionRow>, DataError>;

    /// `versions.listLiveForPackages` keyed by package id (asc order inside).
    async fn list_live_versions_for_packages(
        &self,
        packages: &[PackageHandle],
        order_created_desc: bool,
    ) -> Result<BTreeMap<String, Vec<VersionRow>>, DataError>;

    /// `versions.listSearchVersionsForPackages`: preferred version per package
    /// with latest-live fallback; `preferred` maps package ids to versions.
    async fn list_search_versions_for_packages(
        &self,
        packages: &[PackageHandle],
        preferred: &[(String, String)],
    ) -> Result<BTreeMap<String, SearchVersion>, DataError>;

    /// `versions.listLiveFingerprints`, ordered by version.
    async fn list_live_fingerprints(
        &self,
        package: &PackageHandle,
    ) -> Result<Vec<VersionFingerprint>, DataError>;

    /// `versions.listRepositoryMetadata` — repo-wide unless `package` given.
    async fn list_repository_version_metadata(
        &self,
        package: Option<&PackageHandle>,
        live_only: bool,
    ) -> Result<Vec<VersionDigest>, DataError>;

    /// `versions.listLiveNames` — same deterministic order as
    /// [`Self::list_live_versions`].
    async fn list_live_version_names(
        &self,
        package: &PackageHandle,
        order_created_desc: bool,
    ) -> Result<Vec<String>, DataError>;

    /// `versions.create` — `Ok(None)` when a live version already exists.
    async fn create_package_version(
        &self,
        input: VersionWriteInput,
    ) -> Result<Option<String>, DataError>;

    /// `versions.upsert` — returns the version id.
    async fn upsert_package_version(&self, input: VersionWriteInput) -> Result<String, DataError>;

    /// `versions.upsertWithBlobRef` (blob store + version upsert + asset attach).
    async fn upsert_package_version_with_blob_ref(
        &self,
        input: UpsertVersionBlobInput,
    ) -> Result<UpsertVersionBlobOutcome, DataError>;

    /// Commit the staged blob as a new version, or release its ref on conflict.
    async fn commit_or_release_blob(
        &self,
        input: CommitVersionBlobInput,
    ) -> Result<CommitOutcome, DataError>;

    /// `versions.patch`: run `compute` against the FOR-UPDATE-locked row inside
    /// the implementation's transaction; `PatchDecision.result` comes back as
    /// `serde_json::Value` (TS generic `T`, serialized).
    async fn patch_package_version(
        &self,
        package: &PackageHandle,
        version: &str,
        compute: Box<dyn for<'a> FnOnce(Option<&'a PatchVersionRow>) -> PatchDecision + Send>,
    ) -> Result<serde_json::Value, DataError>;

    /// `versions.updateMetadata` (`updatePackageVersionMetadata`).
    async fn update_version_metadata(
        &self,
        version_id: &str,
        metadata: serde_json::Value,
        size_bytes: Option<i64>,
    ) -> Result<(), DataError>;

    /// `versions.listPublishers`, ordered by created_at.
    async fn list_publishers(&self, package: &PackageHandle) -> Result<Vec<Publisher>, DataError>;

    /// Soft-delete every live version of `package` whose content matches
    /// `digest` (`markContentPackageVersionsDeletedByDigest`).
    async fn mark_package_versions_deleted_by_digest(
        &self,
        package: &PackageHandle,
        digest: &str,
    ) -> Result<(), DataError>;

    // ---- tags --------------------------------------------------------------

    /// `tags.listLive` — ordered by tag for deterministic serialization.
    async fn list_live_tags(&self, package: &PackageHandle) -> Result<Vec<TagEntry>, DataError>;

    /// `tags.listLiveForPackages` keyed by package id.
    async fn list_live_tags_for_packages(
        &self,
        packages: &[PackageHandle],
    ) -> Result<BTreeMap<String, Vec<TagEntry>>, DataError>;

    /// `tags.set` (`setDistTag`; version-existence assertion stays caller-side).
    async fn set_tag(
        &self,
        package: &PackageHandle,
        tag: &str,
        version_id: &str,
    ) -> Result<(), DataError>;

    /// `tags.delete` (`deleteDistTag`).
    async fn delete_tag(&self, package: &PackageHandle, tag: &str) -> Result<(), DataError>;

    /// `tags.replace` (`replaceDistTags` transactional prune+upsert, also
    /// maintaining `packages.latest_version` from the `latest` entry).
    async fn replace_tags(
        &self,
        package: &PackageHandle,
        desired: &[TagReplacement],
    ) -> Result<(), DataError>;

    /// `tags.updateLatestVersion` (`updatePackageLatestVersion`).
    async fn update_latest_version(
        &self,
        package: &PackageHandle,
        latest_version: Option<&str>,
    ) -> Result<(), DataError>;

    // ---- content -----------------------------------------------------------

    /// `content.isArtifactBlocked` (scan-policy gate).
    async fn is_artifact_blocked(&self, digest: &str) -> Result<bool, DataError>;

    /// `content.areAllArtifactsBlocked`.
    async fn are_all_artifacts_blocked(&self, digests: &[String]) -> Result<bool, DataError>;

    /// Serve the blob if scan policy allows it; returns whichever of the
    /// precomputed not-modified/blocked/plain responses applies.
    async fn serve_blob_if_clean(
        &self,
        directive: ServeBlobDirective,
    ) -> Result<crate::RegistryResponse, DataError>;

    /// `content.uploadBlobStream` — CAS put without a blob ref.
    async fn upload_blob_stream(
        &self,
        stream: ByteStream,
        expected_digest: Option<&str>,
    ) -> Result<BlobPut, DataError>;

    /// `content.discardUploadedBlob` — best-effort cleanup of a non-deduped put.
    async fn discard_uploaded_blob(&self, put: Option<&BlobPut>) -> Result<(), DataError>;

    async fn blob_ref_exists(&self, key: &ServeBlobRefKey) -> Result<bool, DataError>;

    /// `content.getBlobRef` — info only (size); byte access stays platform-side.
    async fn get_blob_ref(&self, key: &ServeBlobRefKey) -> Result<Option<BlobRefInfo>, DataError>;

    async fn store_blob_with_ref(
        &self,
        input: StoreBlobWithRefInput,
    ) -> Result<StoredBlob, DataError>;

    /// `content.storeBlobStreamWithRef` (+ optional asset attach).
    async fn store_blob_stream_with_ref(
        &self,
        input: StoreBlobStreamWithRefInput,
    ) -> Result<StoredBlob, DataError>;

    /// `content.ensureBlobRef` (idempotent ref creation; asset attach included).
    async fn ensure_blob_ref(&self, key: &ServeBlobRefKey) -> Result<EnsuredBlobRef, DataError>;

    /// `content.releaseBlobRef` (+ asset-ref deletion, refcount/CAS GC).
    async fn release_blob_ref(&self, key: &ServeBlobRefKey) -> Result<(), DataError>;

    // ---- staging keys ------------------------------------------------------

    async fn staging_put_key(&self, key: &str, data: Bytes) -> Result<(), DataError>;

    async fn staging_put_key_stream(&self, key: &str, stream: ByteStream) -> Result<(), DataError>;

    /// Stream the staged object back (missing key ⇒ error, like `readKey`).
    async fn staging_read_key(&self, key: &str) -> Result<ByteStream, DataError>;

    async fn staging_bytes_at_key(&self, key: &str) -> Result<Bytes, DataError>;

    async fn staging_stat_key(&self, key: &str) -> Result<Option<StagedBlobStat>, DataError>;

    async fn staging_delete_key(&self, key: &str) -> Result<(), DataError>;

    // ---- upload sessions ---------------------------------------------------

    /// `contentStore.createUploadSession` (`createContentUploadSession`).
    async fn upload_session_create(&self, input: UploadSessionCreate) -> Result<(), DataError>;

    /// `contentStore.loadUploadSession` — any state, `None` when unknown.
    async fn upload_session_status(
        &self,
        scope: &str,
        uuid: &str,
    ) -> Result<Option<UploadSession>, DataError>;

    /// Append a chunk under the session row lock: staging-budget assert +
    /// streamed staged write + `updateOpen`. Returns the new offset
    /// (PATCH-upload path of `oci-uploads.ts`).
    async fn upload_session_resume(
        &self,
        scope: &str,
        uuid: &str,
        next_offset_bytes: i64,
        max_staged_bytes: u64,
        stream: ByteStream,
    ) -> Result<i64, DataError>;

    /// Finalize a chunked session under its row lock; uploaded completion is
    /// rejected when its offset/multipart snapshot became stale.
    async fn upload_session_complete_chunked(
        &self,
        scope: &str,
        uuid: &str,
        completion: ChunkedCompletion,
    ) -> Result<Option<StoredBlob>, DataError>;

    /// `contentStore.markUploadSessionAborted` (+ staged-storage cleanup).
    async fn upload_session_abort(&self, scope: &str, uuid: &str) -> Result<(), DataError>;

    // ---- assets ------------------------------------------------------------

    /// `assets.upsert` (`upsertRegistryAsset` + optional scan-outbox record).
    async fn upsert_asset(&self, input: AssetUpsertInput) -> Result<(), DataError>;

    /// Minimal live-asset summary for scoped serving
    /// (`findRegistryAssetByScope`, deleted excluded).
    async fn find_asset_by_scope(
        &self,
        role: &str,
        scope: &str,
    ) -> Result<Option<AssetSummary>, DataError>;

    /// Soft-delete assets bound to a package version
    /// (`registry_assets.deleted_at`); returns affected rows.
    async fn soft_delete_assets_for_version(&self, version_id: &str) -> Result<u64, DataError>;

    // ---- repositories / upstream ------------------------------------------

    /// Highest-priority upstream of a proxy repo
    /// (`loadUpstream` in `repositories/upstreams.ts`).
    async fn resolve_upstream(&self, repository_id: &str) -> Result<Option<Upstream>, DataError>;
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
    pub data: Arc<dyn RegistryData>,
    /// Request-scoped OCI content store (`REGISTRY_CONTENT_V1`).
    pub content: Arc<dyn OciContentStore>,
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

    /// In-memory [`RegistryData`] fake recording the calls the helpers make;
    /// unexercised ops return empty/neutral defaults.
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
    impl RegistryData for MemData {
        async fn find_package_by_name(
            &self,
            org_id: &str,
            repository_id: &str,
            name: &str,
        ) -> Result<Option<PackageRow>, DataError> {
            let _ = (org_id, repository_id);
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

        async fn list_package_names(
            &self,
            _repository_id: &str,
            _query: Option<&str>,
            _limit: Option<i64>,
            _offset: i64,
        ) -> Result<Vec<PackageName>, DataError> {
            Ok(self
                .packages
                .lock()
                .expect("mutex")
                .values()
                .map(|p| PackageName { name: p.name.clone() })
                .collect())
        }

        async fn list_packages(
            &self,
            _repository_id: &str,
        ) -> Result<Vec<PackageHandle>, DataError> {
            Ok(self.packages.lock().expect("mutex").values().map(PackageHandle::from).collect())
        }

        async fn search_packages(
            &self,
            _repository_id: &str,
            _text: &str,
            _from: i64,
            _size: i64,
        ) -> Result<PackageSearchResult, DataError> {
            Ok(PackageSearchResult { packages: vec![], total: 0 })
        }

        async fn find_version(
            &self,
            package: &PackageHandle,
            version: &str,
        ) -> Result<Option<VersionRow>, DataError> {
            self.find_live_version(package, version).await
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

        async fn version_exists(
            &self,
            package: &PackageHandle,
            version: &str,
        ) -> Result<bool, DataError> {
            Ok(self.find_version(package, version).await?.is_some())
        }

        async fn list_version_names(
            &self,
            package: &PackageHandle,
        ) -> Result<Vec<String>, DataError> {
            Ok(self
                .versions
                .lock()
                .expect("mutex")
                .keys()
                .filter(|(name, _)| name == &package.name)
                .map(|(_, v)| v.clone())
                .collect())
        }

        async fn list_live_versions(
            &self,
            package: &PackageHandle,
            opts: ListVersionsOpts,
        ) -> Result<Vec<VersionRow>, DataError> {
            let _ = opts.limit;
            let mut rows: Vec<VersionRow> = self
                .versions
                .lock()
                .expect("mutex")
                .iter()
                .filter(|((name, _), _)| name == &package.name)
                .map(|(_, row)| row.clone())
                .collect();
            rows.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
            if opts.order_created_desc {
                rows.reverse();
            }
            Ok(rows)
        }

        async fn list_live_versions_for_packages(
            &self,
            packages: &[PackageHandle],
            order_created_desc: bool,
        ) -> Result<BTreeMap<String, Vec<VersionRow>>, DataError> {
            let mut out = BTreeMap::new();
            for p in packages {
                out.insert(
                    p.id.clone(),
                    self.list_live_versions(
                        p,
                        ListVersionsOpts { order_created_desc, limit: None },
                    )
                    .await?,
                );
            }
            Ok(out)
        }

        async fn list_search_versions_for_packages(
            &self,
            packages: &[PackageHandle],
            preferred: &[(String, String)],
        ) -> Result<BTreeMap<String, SearchVersion>, DataError> {
            let mut out = BTreeMap::new();
            let by_id: HashMap<&str, &PackageHandle> =
                packages.iter().map(|p| (p.id.as_str(), p)).collect();
            for (id, wanted) in preferred {
                if let Some(p) = by_id.get(id.as_str())
                    && let Some(row) = self.find_live_version(p, wanted).await?
                {
                    out.insert(
                        id.clone(),
                        SearchVersion {
                            package_id: p.id.clone(),
                            version: row.version,
                            metadata: row.metadata,
                            created_at: row.created_at,
                        },
                    );
                }
            }
            for p in packages {
                if out.contains_key(&p.id) {
                    continue;
                }
                if let Some(row) = self.find_live_version(p, &format!("v{}", p.id)).await?.or(None)
                {
                    out.insert(
                        p.id.clone(),
                        SearchVersion {
                            package_id: p.id.clone(),
                            version: row.version,
                            metadata: row.metadata,
                            created_at: row.created_at,
                        },
                    );
                }
            }
            Ok(out)
        }

        async fn list_live_fingerprints(
            &self,
            package: &PackageHandle,
        ) -> Result<Vec<VersionFingerprint>, DataError> {
            Ok(self
                .list_live_versions(package, Default::default())
                .await?
                .into_iter()
                .map(|row| VersionFingerprint { version: row.version, updated_at: row.updated_at })
                .collect())
        }

        async fn list_repository_version_metadata(
            &self,
            _package: Option<&PackageHandle>,
            live_only: bool,
        ) -> Result<Vec<VersionDigest>, DataError> {
            let _ = live_only;
            Ok(vec![])
        }

        async fn list_live_version_names(
            &self,
            package: &PackageHandle,
            order_created_desc: bool,
        ) -> Result<Vec<String>, DataError> {
            Ok(self
                .list_live_versions(package, ListVersionsOpts { order_created_desc, limit: None })
                .await?
                .into_iter()
                .map(|row| row.version)
                .collect())
        }

        async fn create_package_version(
            &self,
            _input: VersionWriteInput,
        ) -> Result<Option<String>, DataError> {
            Ok(Some("ver_new".to_string()))
        }

        async fn upsert_package_version(
            &self,
            _input: VersionWriteInput,
        ) -> Result<String, DataError> {
            Ok("ver_upserted".to_string())
        }

        async fn upsert_package_version_with_blob_ref(
            &self,
            _input: UpsertVersionBlobInput,
        ) -> Result<UpsertVersionBlobOutcome, DataError> {
            Ok(UpsertVersionBlobOutcome {
                stored: StoredBlob {
                    digest: "sha256:abc".to_string(),
                    size: 3,
                    deduped: false,
                    ref_created: true,
                    blob_ref_id: "ref_1".to_string(),
                },
                version_id: "ver_1".to_string(),
            })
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

        async fn patch_package_version(
            &self,
            _package: &PackageHandle,
            _version: &str,
            compute: Box<dyn for<'a> FnOnce(Option<&'a PatchVersionRow>) -> PatchDecision + Send>,
        ) -> Result<serde_json::Value, DataError> {
            Ok(compute(None).result)
        }

        async fn update_version_metadata(
            &self,
            _version_id: &str,
            _metadata: serde_json::Value,
            _size_bytes: Option<i64>,
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn list_publishers(
            &self,
            _package: &PackageHandle,
        ) -> Result<Vec<Publisher>, DataError> {
            Ok(vec![])
        }

        async fn mark_package_versions_deleted_by_digest(
            &self,
            _package: &PackageHandle,
            _digest: &str,
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn list_live_tags(
            &self,
            _package: &PackageHandle,
        ) -> Result<Vec<TagEntry>, DataError> {
            Ok(vec![])
        }

        async fn list_live_tags_for_packages(
            &self,
            packages: &[PackageHandle],
        ) -> Result<BTreeMap<String, Vec<TagEntry>>, DataError> {
            Ok(packages.iter().map(|p| (p.id.clone(), vec![])).collect())
        }

        async fn set_tag(
            &self,
            _package: &PackageHandle,
            _tag: &str,
            _version_id: &str,
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn delete_tag(&self, _package: &PackageHandle, _tag: &str) -> Result<(), DataError> {
            Ok(())
        }

        async fn replace_tags(
            &self,
            _package: &PackageHandle,
            _desired: &[TagReplacement],
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn update_latest_version(
            &self,
            _package: &PackageHandle,
            _latest_version: Option<&str>,
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn is_artifact_blocked(&self, _digest: &str) -> Result<bool, DataError> {
            Ok(false)
        }

        async fn are_all_artifacts_blocked(&self, _digests: &[String]) -> Result<bool, DataError> {
            Ok(false)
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

        async fn upload_blob_stream(
            &self,
            stream: ByteStream,
            expected_digest: Option<&str>,
        ) -> Result<BlobPut, DataError> {
            use futures::StreamExt;
            let mut size: i64 = 0;
            let mut data = Vec::new();
            let mut stream = stream;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                size += chunk.len() as i64;
                data.extend_from_slice(&chunk);
            }
            let digest =
                expected_digest.unwrap_or(&format!("sha256:{:016x}", fnv1a(&data))).to_string();
            Ok(BlobPut { digest, size, deduped: false })
        }

        async fn discard_uploaded_blob(&self, _put: Option<&BlobPut>) -> Result<(), DataError> {
            Ok(())
        }

        async fn blob_ref_exists(&self, key: &ServeBlobRefKey) -> Result<bool, DataError> {
            Ok(self.existing_refs.lock().expect("mutex").contains(key))
        }

        async fn get_blob_ref(
            &self,
            key: &ServeBlobRefKey,
        ) -> Result<Option<BlobRefInfo>, DataError> {
            Ok(self.existing_refs.lock().expect("mutex").contains(key).then(|| BlobRefInfo {
                digest: key.digest.clone(),
                kind: key.kind.clone(),
                scope: key.scope.clone(),
                size_bytes: 3,
            }))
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

        async fn store_blob_stream_with_ref(
            &self,
            input: StoreBlobStreamWithRefInput,
        ) -> Result<StoredBlob, DataError> {
            Ok(StoredBlob {
                digest: input.expected_digest.unwrap_or_else(|| "sha256:abc".to_string()),
                size: 3,
                deduped: false,
                ref_created: true,
                blob_ref_id: "ref_1".to_string(),
            })
        }

        async fn ensure_blob_ref(
            &self,
            key: &ServeBlobRefKey,
        ) -> Result<EnsuredBlobRef, DataError> {
            Ok(EnsuredBlobRef {
                digest: key.digest.clone(),
                size: 3,
                ref_created: true,
                blob_ref_id: "ref_1".to_string(),
            })
        }

        async fn release_blob_ref(&self, _key: &ServeBlobRefKey) -> Result<(), DataError> {
            Ok(())
        }

        async fn staging_put_key(&self, _key: &str, _data: Bytes) -> Result<(), DataError> {
            Ok(())
        }

        async fn staging_put_key_stream(
            &self,
            _key: &str,
            mut stream: ByteStream,
        ) -> Result<(), DataError> {
            use futures::StreamExt;
            while let Some(chunk) = stream.next().await {
                chunk?;
            }
            Ok(())
        }

        async fn staging_read_key(&self, _key: &str) -> Result<ByteStream, DataError> {
            Ok(Box::pin(futures::stream::empty()))
        }

        async fn staging_bytes_at_key(&self, _key: &str) -> Result<Bytes, DataError> {
            Ok(Bytes::new())
        }

        async fn staging_stat_key(&self, _key: &str) -> Result<Option<StagedBlobStat>, DataError> {
            Ok(None)
        }

        async fn staging_delete_key(&self, _key: &str) -> Result<(), DataError> {
            Ok(())
        }

        async fn upload_session_create(
            &self,
            _input: UploadSessionCreate,
        ) -> Result<(), DataError> {
            Ok(())
        }

        async fn upload_session_status(
            &self,
            _scope: &str,
            _uuid: &str,
        ) -> Result<Option<UploadSession>, DataError> {
            Ok(None)
        }

        async fn upload_session_resume(
            &self,
            _scope: &str,
            _uuid: &str,
            next_offset_bytes: i64,
            _max_staged_bytes: u64,
            mut stream: ByteStream,
        ) -> Result<i64, DataError> {
            use futures::StreamExt;
            while let Some(chunk) = stream.next().await {
                chunk?;
            }
            Ok(next_offset_bytes)
        }

        async fn upload_session_complete_chunked(
            &self,
            _scope: &str,
            _uuid: &str,
            completion: ChunkedCompletion,
        ) -> Result<Option<StoredBlob>, DataError> {
            Ok(match completion {
                ChunkedCompletion::Uploaded { put, .. } => Some(StoredBlob {
                    digest: put.digest,
                    size: put.size,
                    deduped: put.deduped,
                    ref_created: true,
                    blob_ref_id: "ref_1".to_string(),
                }),
                ChunkedCompletion::FinalizeOffset { .. } => None,
            })
        }

        async fn upload_session_abort(&self, _scope: &str, _uuid: &str) -> Result<(), DataError> {
            Ok(())
        }

        async fn upsert_asset(&self, _input: AssetUpsertInput) -> Result<(), DataError> {
            Ok(())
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

        async fn soft_delete_assets_for_version(
            &self,
            _version_id: &str,
        ) -> Result<u64, DataError> {
            Ok(0)
        }

        async fn resolve_upstream(
            &self,
            _repository_id: &str,
        ) -> Result<Option<Upstream>, DataError> {
            Ok(None)
        }
    }

    /// Deterministic stand-in digest so tests never depend on real hashing.
    fn fnv1a(data: &[u8]) -> u64 {
        data.iter()
            .fold(0xcbf29ce484222325u64, |acc, b| (acc ^ u64::from(*b)).wrapping_mul(0x100000001b3))
    }

    pub fn test_data_handle() -> Arc<dyn RegistryData> {
        Arc::new(MemData::default())
    }

    /// Default in-memory [`OciContentStore`] for [`test_ctx`] and friends.
    pub fn test_content_handle() -> Arc<dyn OciContentStore> {
        Arc::new(MemOciContent::default())
    }

    /// `createTestRegistryContext()` equivalent.
    pub fn test_ctx() -> RequestCtx {
        RequestCtx {
            repo: test_repo(),
            principal: Arc::new(Principal::Anonymous),
            data: test_data_handle(),
            content: test_content_handle(),
            limits: UploadLimits::default(),
            base_url: "https://registry.example.test".to_string(),
            authorize: Arc::new(|_action, _resource| Box::pin(async { Decision::ALLOW })),
            enqueue_scan: Arc::new(|_input| Box::pin(async {})),
            log: tracing::Span::none(),
        }
    }

    /// In-memory [`OciContentStore`] fake keyed like the SQL rows: manifests
    /// by `(repository_id, digest)`, content tags by `(package_id, tag)`,
    /// blob refs by `(scope, digest)`. Divergences from the SQL semantics are
    /// documented per-op below; unexercised ops return empty defaults.
    #[derive(Default)]
    pub struct MemOciContent {
        pub manifests: Mutex<HashMap<(String, String), ManifestRecord>>,
        pub tags: Mutex<HashMap<(String, String), ContentTagEntry>>,
        pub blob_refs: Mutex<HashMap<(String, String), ()>>,
        pub manifest_blob_refs: Mutex<HashMap<String, Vec<String>>>,
        pub mount_sources: Mutex<HashMap<String, Vec<MountSource>>>,
    }

    #[async_trait]
    impl OciContentStore for MemOciContent {
        async fn commit_manifest(
            &self,
            input: CommitManifestInput,
        ) -> Result<ManifestHandle, DataError> {
            let repo = input.package.repository_id.clone();
            if let Some(scoped) = &input.blob_digests {
                let refs = self.blob_refs.lock().expect("mutex");
                let missing: Vec<String> = scoped
                    .digests
                    .iter()
                    .filter(|d| !refs.contains_key(&(scoped.scope.clone(), (*d).clone())))
                    .cloned()
                    .collect();
                drop(refs);
                if !missing.is_empty() {
                    return Err(hooti_core::errors::RegistryError::new(
                        http::StatusCode::BAD_REQUEST,
                        hooti_core::errors::RegistryErrorCode::BlobUnknown,
                        format!("manifest references unknown blobs: {}", missing.join(", ")),
                    ));
                }
            }
            let handle = ManifestHandle {
                // Deterministic id derived from the digest (SQL ids are opaque).
                id: format!("cm_{:016x}", fnv1a(input.manifest.digest.as_bytes())),
                repository_id: repo.clone(),
                digest: input.manifest.digest.clone(),
            };
            // The store assigns identity on upsert (TS UpsertContentManifestInput
            // carries none), so the resolved row echoes the handle.
            let mut stored = input.manifest;
            stored.id = handle.id.clone();
            stored.repository_id = repo.clone();
            self.manifests.lock().expect("mutex").insert((repo, stored.digest.clone()), stored);
            let mut tags = self.tags.lock().expect("mutex");
            for tag in &input.tags {
                tags.insert(
                    (input.package.id.clone(), tag.clone()),
                    ContentTagEntry { tag: tag.clone(), manifest_digest: handle.digest.clone() },
                );
            }
            Ok(handle)
        }

        async fn resolve_manifest(
            &self,
            package: &PackageHandle,
            reference: &str,
        ) -> Result<Option<ManifestRecord>, DataError> {
            // TS uses the shared SHA256_PREFIX constant.
            if reference.starts_with("sha256:") {
                {
                    let tags = self.tags.lock().expect("mutex");
                    let tagged =
                        tags.values().filter(|e| e.manifest_digest == reference).any(|_| true);
                    if tagged {
                        return Ok(self
                            .manifests
                            .lock()
                            .expect("mutex")
                            .get(&(package.repository_id.clone(), reference.to_string()))
                            .cloned());
                    }
                }
                // Fallback: any live manifest of the repository with this
                // digest (the version-metadata gate is not modeled here).
                return Ok(self
                    .manifests
                    .lock()
                    .expect("mutex")
                    .get(&(package.repository_id.clone(), reference.to_string()))
                    .cloned());
            }
            let entry = self
                .tags
                .lock()
                .expect("mutex")
                .get(&(package.id.clone(), reference.to_string()))
                .cloned();
            match entry {
                Some(e) => Ok(self
                    .manifests
                    .lock()
                    .expect("mutex")
                    .get(&(package.repository_id.clone(), e.manifest_digest))
                    .cloned()),
                None => Ok(None),
            }
        }

        async fn list_content_tags(
            &self,
            package: &PackageHandle,
            opts: ContentTagListOptions,
        ) -> Result<ContentTagPage, DataError> {
            let mut names: Vec<String> = self
                .tags
                .lock()
                .expect("mutex")
                .iter()
                .filter(|((pid, _), _)| pid == &package.id)
                .map(|(_, e)| e.tag.clone())
                .collect();
            names.sort();
            if let Some(last) = &opts.last {
                names.retain(|t| t > last);
            }
            let limit = opts.page_size.map(|n| n.max(0) as usize);
            let truncated = limit.is_some_and(|l| names.len() > l);
            names.truncate(limit.unwrap_or(usize::MAX));
            Ok(ContentTagPage { tags: names, truncated })
        }

        async fn list_subject_manifests(
            &self,
            subject_digest: &str,
        ) -> Result<Vec<ManifestRecord>, DataError> {
            Ok(self
                .manifests
                .lock()
                .expect("mutex")
                .values()
                .filter(|m| m.subject_digest.as_deref() == Some(subject_digest))
                .cloned()
                .collect())
        }

        async fn list_existing_manifest_digests(
            &self,
            package: &PackageHandle,
            digests: &[String],
        ) -> Result<Vec<String>, DataError> {
            let store = self.manifests.lock().expect("mutex");
            Ok(digests
                .iter()
                .filter(|d| store.contains_key(&(package.repository_id.clone(), (*d).clone())))
                .cloned()
                .collect())
        }

        async fn list_existing_blob_ref_digests(
            &self,
            scope: &str,
            digests: &[String],
        ) -> Result<Vec<String>, DataError> {
            let refs = self.blob_refs.lock().expect("mutex");
            Ok(digests
                .iter()
                .filter(|d| refs.contains_key(&(scope.to_string(), (*d).clone())))
                .cloned()
                .collect())
        }

        async fn list_manifest_digests_referencing_blob(
            &self,
            package: &PackageHandle,
            digest: &str,
        ) -> Result<Vec<String>, DataError> {
            let manifests = self.manifests.lock().expect("mutex");
            let refs = self.manifest_blob_refs.lock().expect("mutex");
            let mut out: Vec<String> = manifests
                .iter()
                .filter(|((repo, dg), _)| {
                    repo == &package.repository_id
                        && refs.get(dg).is_some_and(|v| v.iter().any(|r| r == digest))
                })
                .map(|(_, m)| m.digest.clone())
                .collect();
            out.sort();
            out.dedup();
            Ok(out)
        }

        async fn delete_tags_for_manifest(
            &self,
            package: &PackageHandle,
            manifest: &ManifestHandle,
        ) -> Result<(), DataError> {
            self.tags.lock().expect("mutex").retain(|(pid, _), e| {
                !(pid == &package.id && e.manifest_digest == manifest.digest)
            });
            Ok(())
        }

        async fn delete_tag(&self, package: &PackageHandle, tag: &str) -> Result<bool, DataError> {
            Ok(self
                .tags
                .lock()
                .expect("mutex")
                .remove(&(package.id.clone(), tag.to_string()))
                .is_some())
        }

        async fn delete_manifest_if_unassociated(
            &self,
            manifest: &ManifestHandle,
            digest: &str,
        ) -> Result<bool, DataError> {
            // The live-version association check is not modeled (no versions
            // table in this fake); only tags pin manifests here.
            if self
                .tags
                .lock()
                .expect("mutex")
                .values()
                .any(|e| e.manifest_digest == manifest.digest)
            {
                return Ok(false);
            }
            Ok(self
                .manifests
                .lock()
                .expect("mutex")
                .remove(&(manifest.repository_id.clone(), digest.to_string()))
                .is_some())
        }

        async fn list_live_manifests_for_package(
            &self,
            package: &PackageHandle,
        ) -> Result<Vec<ManifestRawRecord>, DataError> {
            let mut digests: Vec<String> = self
                .tags
                .lock()
                .expect("mutex")
                .iter()
                .filter(|((pid, _), _)| pid == &package.id)
                .map(|(_, e)| e.manifest_digest.clone())
                .collect();
            digests.sort();
            digests.dedup();
            let store = self.manifests.lock().expect("mutex");
            Ok(digests
                .into_iter()
                .filter_map(|d| {
                    store
                        .get(&(package.repository_id.clone(), d.clone()))
                        .map(|m| ManifestRawRecord { digest: d, raw: m.raw.clone() })
                })
                .collect())
        }

        async fn list_mount_sources(&self, digest: &str) -> Result<Vec<MountSource>, DataError> {
            Ok(self.mount_sources.lock().expect("mutex").get(digest).cloned().unwrap_or_default())
        }

        async fn replace_manifest_blob_refs(
            &self,
            _package: &PackageHandle,
            manifest: &ManifestHandle,
            digests: &[String],
        ) -> Result<(), DataError> {
            let mut sorted: Vec<String> = digests.to_vec();
            sorted.sort();
            sorted.dedup();
            self.manifest_blob_refs.lock().expect("mutex").insert(manifest.digest.clone(), sorted);
            Ok(())
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "single stateful roundtrip test keeps OCI store operation ordering explicit"
    )]
    async fn oci_content_store_fake_roundtrip() {
        use hooti_core::errors::RegistryErrorCode;

        let pkg = PackageHandle {
            id: "pkg_1".to_string(),
            org_id: "org_1".to_string(),
            repository_id: "repo_1".to_string(),
            name: "acme/app".to_string(),
        };
        let record = ManifestRecord {
            id: "cm_seed".to_string(),
            repository_id: pkg.repository_id.clone(),
            digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            media_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
            artifact_type: None,
            subject_digest: None,
            raw: Bytes::from_static(b"{\"schemaVersion\":2}"),
            size: 20,
            config_digest: Some(
                "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                    .to_string(),
            ),
        };
        let mem = MemOciContent::default();
        mem.blob_refs
            .lock()
            .unwrap()
            .insert(("v2/acme/app".to_string(), "sha256:layer".to_string()), ());
        mem.mount_sources.lock().unwrap().insert(
            "sha256:layer".to_string(),
            vec![MountSource {
                org_id: "org_1".to_string(),
                id: "repo_a".to_string(),
                mount_path: "v2/acme/app".to_string(),
                visibility: Visibility::Public,
                scope: "acme/app".to_string(),
            }],
        );
        let store: Arc<dyn OciContentStore> = Arc::new(mem);

        let handle = store
            .commit_manifest(CommitManifestInput {
                package: pkg.clone(),
                tags: vec!["latest".to_string(), "v1".to_string()],
                manifest: record.clone(),
                blob_digests: Some(ScopedDigests {
                    scope: "v2/acme/app".to_string(),
                    digests: vec!["sha256:layer".to_string()],
                }),
            })
            .await
            .unwrap();
        assert_eq!(handle.digest, record.digest);

        let err = store
            .commit_manifest(CommitManifestInput {
                package: pkg.clone(),
                tags: vec![],
                manifest: record.clone(),
                blob_digests: Some(ScopedDigests {
                    scope: "v2/acme/app".to_string(),
                    digests: vec!["sha256:nope".to_string()],
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, RegistryErrorCode::BlobUnknown);

        let resolved = store.resolve_manifest(&pkg, "latest").await.unwrap().unwrap();
        assert_eq!(resolved.digest, record.digest);
        // The delete path builds its ManifestHandle off the resolved row.
        assert_eq!(resolved.id, handle.id);
        assert_eq!(resolved.repository_id, handle.repository_id);
        assert_eq!(
            store.resolve_manifest(&pkg, &record.digest).await.unwrap().unwrap().raw,
            record.raw
        );
        assert!(store.resolve_manifest(&pkg, "ghost").await.unwrap().is_none());

        let page = store.list_content_tags(&pkg, ContentTagListOptions::default()).await.unwrap();
        assert_eq!(page.tags, vec!["latest", "v1"]);
        assert!(!page.truncated);
        let page = store
            .list_content_tags(
                &pkg,
                ContentTagListOptions { last: Some("latest".to_string()), page_size: Some(1) },
            )
            .await
            .unwrap();
        assert_eq!(page.tags, vec!["v1"]);
        assert!(!page.truncated);
        assert!(store.delete_tag(&pkg, "v1").await.unwrap());
        let page = store.list_content_tags(&pkg, ContentTagListOptions::default()).await.unwrap();
        assert_eq!(page.tags, vec!["latest"]);
        assert!(!store.delete_tag(&pkg, "ghost").await.unwrap());

        store
            .replace_manifest_blob_refs(
                &pkg,
                &handle,
                &["sha256:b".to_string(), "sha256:a".to_string(), "sha256:a".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .list_existing_manifest_digests(
                    &pkg,
                    &[record.digest.clone(), "sha256:zzz".to_string()]
                )
                .await
                .unwrap(),
            vec![record.digest.clone()]
        );
        assert_eq!(
            store
                .list_existing_blob_ref_digests(
                    "v2/acme/app",
                    &["sha256:layer".to_string(), "sha256:none".to_string()],
                )
                .await
                .unwrap(),
            vec!["sha256:layer"]
        );
        assert_eq!(
            store.list_manifest_digests_referencing_blob(&pkg, "sha256:a").await.unwrap(),
            vec![record.digest.clone()]
        );
        assert!(store.list_mount_sources("sha256:layer").await.unwrap().len() == 1);
        assert!(store.list_mount_sources("sha256:absent").await.unwrap().is_empty());
        let live = store.list_live_manifests_for_package(&pkg).await.unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].raw, record.raw);

        assert!(!store.delete_manifest_if_unassociated(&handle, &record.digest).await.unwrap());
        store.delete_tags_for_manifest(&pkg, &handle).await.unwrap();
        assert!(
            store
                .list_content_tags(&pkg, ContentTagListOptions::default())
                .await
                .unwrap()
                .tags
                .is_empty()
        );
        assert!(store.delete_manifest_if_unassociated(&handle, &record.digest).await.unwrap());
        assert!(store.resolve_manifest(&pkg, "latest").await.unwrap().is_none());
    }
}
