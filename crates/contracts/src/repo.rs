//! Repository, package, version, asset, policy, and quota contracts.
//!
//! Rust port of `packages/contracts/src/api-v1-repo.ts`.

use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::common::{
    BoundedText, BoundedUInt, Nullish, RawPagination, SafeJsonInteger, TrimmedString, TrimmedText,
    V1DataResponse, V1Digest, V1JsonObject, V1ListResponse, V1Ok, V1PaginationMeta,
    V1RegistryModuleId, V1Uuid, V1WireTimestamp, visit_query_map,
};
use crate::validation::{ContractError, utf16_len};
use crate::{ArtifactState, FindingType, PolicyMode, RepoKind, Severity, Visibility};

// ---------------------------------------------------------------------------
// Validated scalars
// ---------------------------------------------------------------------------

/// Proxy upstream base URL (`z.url().max(2048)`, no trimming).
///
/// Pragmatic mirror of WHATWG `new URL(...)`: a valid scheme followed by a
/// non-empty remainder, without whitespace or control characters.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WireUrl(String);

pub const URL_ERR: &str = "Invalid URL";

impl WireUrl {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// # Errors
    /// Fails when the string is not shape-compatible with a URL.
    pub fn validate(raw: &str) -> Result<(), ContractError> {
        let shaped = match raw.split_once(':') {
            Some((scheme, rest)) => {
                let mut chars = scheme.chars();
                chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                    && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && !rest.is_empty()
            }
            None => false,
        };
        if shaped
            && utf16_len(raw) <= 2048
            && !raw.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            Ok(())
        } else {
            Err(ContractError::new("url", URL_ERR))
        }
    }
}

impl TryFrom<&str> for WireUrl {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl TryFrom<String> for WireUrl {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl Serialize for WireUrl {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WireUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Shared ordering bound for upstream priority and virtual member position
/// (`0..=1_000_000`, lower values tried first).
pub type OrderingPosition = BoundedUInt<0, 1_000_000>;

/// Number of newest package versions kept by retention (`1..=10000`).
pub type KeepLastN = BoundedUInt<1, 10_000>;

/// zod `.default(10)` for [`KeepLastN`].
fn default_keep_last_n() -> KeepLastN {
    BoundedUInt::<1, 10_000>(10)
}

fn default_repo_kind() -> RepoKind {
    RepoKind::Hosted
}

fn default_visibility() -> Visibility {
    Visibility::Private
}

// ---------------------------------------------------------------------------
// Query schemas (pagination extensions need hand-rolled strict parsing)
// ---------------------------------------------------------------------------

/// Registry asset listing filters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct V1AssetListQuery {
    pub limit: u64,
    pub offset: u64,
    /// Limit assets to one package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<V1Uuid>,
    /// Limit assets to one content digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<V1Digest>,
}

struct AssetListQueryVisitor;

impl<'a> Visitor<'a> for AssetListQueryVisitor {
    type Value = V1AssetListQuery;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an asset list query object")
    }

    fn visit_map<A: MapAccess<'a>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut raw = RawPagination::default();
        let mut package_id: Option<V1Uuid> = None;
        let mut digest: Option<V1Digest> = None;
        visit_query_map(&mut map, &mut raw, |key, m| match key {
            "packageId" => {
                package_id = Some(m.next_value()?);
                Ok(true)
            }
            "digest" => {
                digest = Some(m.next_value()?);
                Ok(true)
            }
            _ => Ok(false),
        })?;
        let pagination = raw.finish().map_err(de::Error::custom)?;
        Ok(Self::Value { limit: pagination.limit, offset: pagination.offset, package_id, digest })
    }
}

impl<'de> Deserialize<'de> for V1AssetListQuery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(AssetListQueryVisitor)
    }
}

/// Artifact finding listing filters.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize)]
pub struct V1ArtifactFindingsQuery {
    pub limit: u64,
    pub offset: u64,
    /// Limit findings to one severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
}

struct ArtifactFindingsQueryVisitor;

impl<'a> Visitor<'a> for ArtifactFindingsQueryVisitor {
    type Value = V1ArtifactFindingsQuery;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an artifact findings query object")
    }

    fn visit_map<A: MapAccess<'a>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut raw = RawPagination::default();
        let mut severity: Option<Severity> = None;
        visit_query_map(&mut map, &mut raw, |key, m| {
            if key == "severity" {
                severity = Some(m.next_value()?);
                Ok(true)
            } else {
                Ok(false)
            }
        })?;
        let pagination = raw.finish().map_err(de::Error::custom)?;
        Ok(Self::Value { limit: pagination.limit, offset: pagination.offset, severity })
    }
}

impl<'de> Deserialize<'de> for V1ArtifactFindingsQuery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ArtifactFindingsQueryVisitor)
    }
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// Repository creation request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1CreateRepositoryRequest {
    /// Repository name unique within the organization.
    pub name: TrimmedString<1, 256>,
    pub module_id: V1RegistryModuleId,
    #[serde(default = "default_repo_kind")]
    pub kind: RepoKind,
    #[serde(default = "default_visibility")]
    pub visibility: Visibility,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub description: Option<TrimmedText<2048>>,
}

/// Scan policy upsert request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1ScanPolicyRequest {
    /// Repository name pattern, using `*` for wildcard matches (no trim).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub repository_pattern: Option<BoundedText<512>>,
    pub mode: PolicyMode,
    /// Minimum severity to block in enforce mode (absent | value | null).
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub block_on_severity: Nullish<Severity>,
}

/// Organization quota update request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1QuotaRequest {
    /// Maximum stored bytes, or null for unlimited.
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub max_storage_bytes: Nullish<SafeJsonInteger>,
    /// Maximum package versions or artifacts, or null for unlimited.
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub max_artifacts: Nullish<SafeJsonInteger>,
}

impl Default for V1QuotaRequest {
    fn default() -> Self {
        Self { max_storage_bytes: Nullish(None), max_artifacts: Nullish(None) }
    }
}

/// Retention application request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1RetentionRequest {
    /// Number of newest package versions to keep.
    #[serde(default = "default_keep_last_n")]
    pub keep_last_n: KeepLastN,
}

/// Proxy upstream creation request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1AddUpstreamRequest {
    pub url: WireUrl,
    /// Lower values are tried first.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub priority: Option<OrderingPosition>,
}

/// Virtual repository member creation request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1AddVirtualMemberRequest {
    pub member_repo_id: V1Uuid,
    /// Ordering position within the virtual repository.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub position: Option<OrderingPosition>,
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// Installed registry protocol module capabilities.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1RegistryCapabilities {
    /// Whether the module stores uploads addressed by content digest.
    pub content_addressable: bool,
    /// Whether chunked, resumable uploads are supported.
    pub resumable_uploads: bool,
    /// Whether proxy repositories are supported.
    pub proxyable: bool,
    /// Whether virtual repositories are supported.
    pub virtualizable: bool,
}

/// Installed registry protocol module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1RegistryModule {
    pub id: V1RegistryModuleId,
    pub display_name: String,
    /// URL segment the module mounts repositories under.
    pub mount_segment: String,
    pub capabilities: V1RegistryCapabilities,
}

/// Registry module catalog data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1RegistryModulesData {
    pub modules: Vec<V1RegistryModule>,
}

/// Repository metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1Repository {
    pub id: V1Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<V1Uuid>,
    pub name: String,
    pub module_id: V1RegistryModuleId,
    pub kind: RepoKind,
    pub visibility: Visibility,
    /// Registry URL path prefix.
    pub mount_path: String,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<V1WireTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<V1WireTimestamp>,
}

/// Package summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1PackageSummary {
    pub id: V1Uuid,
    pub name: String,
    /// Latest live version, if known.
    pub latest_version: Option<String>,
}

/// Package version summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1PackageVersionSummary {
    pub version: String,
    /// Total package version size in bytes.
    pub size_bytes: u64,
    pub created_at: V1WireTimestamp,
}

/// Registry asset catalog row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1RegistryAsset {
    pub id: V1Uuid,
    pub org_id: V1Uuid,
    pub repository_id: V1Uuid,
    pub package_id: Option<V1Uuid>,
    pub package_version_id: Option<V1Uuid>,
    pub blob_ref_id: Option<V1Uuid>,
    pub digest: V1Digest,
    /// Stable asset role defined by the owning registry module.
    pub role: String,
    /// Protocol-specific logical owner for the asset.
    pub scope: String,
    pub path: Option<String>,
    pub media_type: Option<String>,
    pub size_bytes: u64,
    pub metadata: V1JsonObject,
    pub created_at: V1WireTimestamp,
    pub updated_at: V1WireTimestamp,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub deleted_at: Nullish<V1WireTimestamp>,
}

/// Package identity shared by several views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PackageIdentity {
    pub id: V1Uuid,
    pub name: String,
}

/// Version half of [`V1PackageVersionDetail`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1VersionDetail {
    pub id: V1Uuid,
    pub version: String,
    pub metadata: V1JsonObject,
    pub size_bytes: u64,
    pub created_at: V1WireTimestamp,
}

/// Package version detail with assets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PackageVersionDetail {
    pub package: V1PackageIdentity,
    pub version: V1VersionDetail,
    pub assets: Vec<V1RegistryAsset>,
}

/// Artifact summary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1ArtifactSummary {
    pub id: V1Uuid,
    pub digest: V1Digest,
    /// Artifact package or image name, if known.
    pub name: Option<String>,
    /// Artifact version or tag, if known.
    pub version: Option<String>,
    pub state: ArtifactState,
    /// Latest policy decision metadata.
    pub policy_decision: Option<V1JsonObject>,
    pub created_at: V1WireTimestamp,
}

/// Artifact finding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1ArtifactFinding {
    /// Vulnerability identifier, when applicable.
    pub vuln_id: Option<String>,
    #[serde(rename = "type")]
    pub finding_type: FindingType,
    pub severity: Severity,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    /// Version containing a fix, if known.
    pub fixed_version: Option<String>,
    pub title: Option<String>,
}

/// Scan policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1ScanPolicy {
    pub id: V1Uuid,
    pub org_id: V1Uuid,
    /// Repository pattern matched by the policy.
    pub repository_pattern: String,
    pub mode: PolicyMode,
    /// Minimum severity blocked by policy.
    pub block_on_severity: Option<Severity>,
    /// Whether malware findings are blocked ("true"/"false" wire strings).
    pub block_on_malware: String,
    /// Denied license expressions, if configured.
    pub deny_licenses: Option<Vec<String>>,
    /// Maximum allowed CVSS score, if configured.
    pub max_cvss: Option<f64>,
    pub created_at: V1WireTimestamp,
    pub updated_at: V1WireTimestamp,
}

/// Organization quota state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1OrgQuota {
    /// Maximum stored bytes, or null.
    pub max_storage_bytes: Option<u64>,
    /// Current stored bytes.
    pub used_storage_bytes: u64,
    /// Maximum artifact count, or null.
    pub max_artifacts: Option<u64>,
    /// Current artifact count.
    pub used_artifacts: u64,
}

/// Repository detail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1RepositoryDetail {
    pub repository: V1Repository,
    pub package_count: u64,
}

/// Package version list data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PackageVersionListData {
    pub package: V1PackageIdentity,
    /// Live package versions.
    pub versions: Vec<V1PackageVersionSummary>,
}

/// Retention application result.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1RetentionResult {
    /// Number of versions pruned by retention.
    pub pruned: u64,
}

// ---------------------------------------------------------------------------
// Response envelopes
// ---------------------------------------------------------------------------

/// Repository response envelope.
pub type V1RepositoryResponse = V1DataResponse<V1Repository>;
/// Repository detail response envelope.
pub type V1RepositoryDetailResponse = V1DataResponse<V1RepositoryDetail>;
/// Paginated repository list response envelope.
pub type V1RepositoryListResponse = V1ListResponse<V1Repository>;
/// Paginated package list response envelope.
pub type V1PackageListResponse = V1ListResponse<V1PackageSummary>;
/// Paginated package-version list response envelope (`data` is one object).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PackageVersionListResponse {
    pub data: V1PackageVersionListData,
    pub pagination: V1PaginationMeta,
}
/// Package version detail response envelope.
pub type V1PackageVersionDetailResponse = V1DataResponse<V1PackageVersionDetail>;
/// Paginated artifact list response envelope.
pub type V1ArtifactListResponse = V1ListResponse<V1ArtifactSummary>;
/// Paginated asset list response envelope.
pub type V1AssetListResponse = V1ListResponse<V1RegistryAsset>;
/// Paginated artifact findings response envelope.
pub type V1ArtifactFindingsResponse = V1ListResponse<V1ArtifactFinding>;
/// Scan policy response envelope.
pub type V1ScanPolicyResponse = V1DataResponse<V1ScanPolicy>;
/// Organization quota response envelope.
pub type V1QuotaResponse = V1DataResponse<V1OrgQuota>;
/// Mutation-ok data response envelope (`{ data: { ok: true } }`).
pub type V1OkResponse = V1DataResponse<V1Ok>;
/// Retention application response envelope.
pub type V1RetentionResponse = V1DataResponse<V1RetentionResult>;
/// Registry modules response envelope.
pub type V1RegistryModulesResponse = V1DataResponse<V1RegistryModulesData>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TS: &str = "2024-01-01T00:00:00.000Z";

    fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    fn asset_row() -> serde_json::Value {
        json!({
            "id": UUID,
            "orgId": UUID,
            "repositoryId": UUID,
            "packageId": null,
            "packageVersionId": null,
            "blobRefId": null,
            "digest": DIGEST,
            "role": "primary",
            "scope": "default",
            "path": null,
            "mediaType": null,
            "sizeBytes": 1,
            "metadata": {},
            "createdAt": TS,
            "updatedAt": TS,
        })
    }

    // -- queries ---------------------------------------------------------------

    #[test]
    fn asset_list_query_extends_pagination_with_optional_filters() {
        let bare: V1AssetListQuery = parse(json!({})).unwrap();
        assert_eq!((bare.limit, bare.offset), (100, 0));
        assert!(bare.package_id.is_none() && bare.digest.is_none());
        let filtered: V1AssetListQuery =
            parse(json!({ "packageId": UUID, "digest": DIGEST })).unwrap();
        assert_eq!(filtered.package_id.unwrap().to_string(), UUID);
        assert!(parse::<V1AssetListQuery>(json!({ "digest": "bad" })).is_err());
        assert!(parse::<V1AssetListQuery>(json!({ "unknown": true })).is_err());
    }

    #[test]
    fn artifact_findings_query_accepts_an_optional_severity() {
        let query: V1ArtifactFindingsQuery = parse(json!({ "severity": "high" })).unwrap();
        assert_eq!(query.severity, Some(Severity::High));
        assert!(parse::<V1ArtifactFindingsQuery>(json!({ "severity": "nope" })).is_err());
    }

    // -- requests ---------------------------------------------------------------

    #[test]
    fn create_repository_request_applies_kind_visibility_defaults() {
        let minimal: V1CreateRepositoryRequest =
            parse(json!({ "name": "lib", "moduleId": "npm" })).unwrap();
        assert_eq!(minimal.name.as_str(), "lib");
        assert_eq!(minimal.kind, RepoKind::Hosted);
        assert_eq!(minimal.visibility, Visibility::Private);

        let trimmed: V1CreateRepositoryRequest = parse(json!({
            "name": "  lib  ",
            "moduleId": "npm",
            "kind": "virtual",
            "visibility": "public",
            "description": "desc",
        }))
        .unwrap();
        assert_eq!(trimmed.name.as_str(), "lib");
        assert_eq!(trimmed.kind, RepoKind::Virtual);
        assert_eq!(trimmed.description.unwrap().as_str(), "desc");

        assert!(
            parse::<V1CreateRepositoryRequest>(json!({ "name": "", "moduleId": "npm" })).is_err()
        );
    }

    #[test]
    fn scan_policy_request_validates_mode_and_nullable_severity() {
        let audit: V1ScanPolicyRequest = parse(json!({ "mode": "audit" })).unwrap();
        assert_eq!(audit.mode, PolicyMode::Audit);
        assert!(audit.block_on_severity.is_absent());
        let enforce: V1ScanPolicyRequest =
            parse(json!({ "mode": "enforce", "blockOnSeverity": "high" })).unwrap();
        assert_eq!(enforce.block_on_severity.into_option(), Some(Severity::High));
        assert!(parse::<V1ScanPolicyRequest>(json!({ "mode": "loose" })).is_err());
        // Explicit null is allowed (nullish).
        let nulled: V1ScanPolicyRequest =
            parse(json!({ "mode": "enforce", "blockOnSeverity": null })).unwrap();
        assert!(nulled.block_on_severity.is_absent());
    }

    #[test]
    fn quota_request_accepts_nullable_bounded_integers() {
        let quota: V1QuotaRequest =
            parse(json!({ "maxStorageBytes": null, "maxArtifacts": 10 })).unwrap();
        assert!(quota.max_storage_bytes.is_absent());
        assert_eq!(quota.max_artifacts.into_option().unwrap().0, 10);
        assert!(parse::<V1QuotaRequest>(json!({ "maxStorageBytes": -1 })).is_err());
        // Beyond the JS safe-integer range is rejected like `.safe()`.
        assert!(
            parse::<V1QuotaRequest>(json!({ "maxStorageBytes": 9_007_199_254_740_992_u64 }))
                .is_err()
        );
    }

    #[test]
    fn retention_request_defaults_keep_last_n() {
        let bare: V1RetentionRequest = parse(json!({})).unwrap();
        assert_eq!(bare.keep_last_n.0, 10);
        let explicit: V1RetentionRequest = parse(json!({ "keepLastN": 5 })).unwrap();
        assert_eq!(explicit.keep_last_n.0, 5);
        assert!(parse::<V1RetentionRequest>(json!({ "keepLastN": 0 })).is_err());
        assert!(parse::<V1RetentionRequest>(json!({ "keepLastN": 10_001 })).is_err());
    }

    #[test]
    fn add_upstream_request_validates_the_upstream_url() {
        let upstream: V1AddUpstreamRequest =
            parse(json!({ "url": "https://up.test", "priority": 1 })).unwrap();
        assert_eq!(upstream.url.as_str(), "https://up.test");
        assert_eq!(upstream.priority.map(|p| p.0), Some(1));
        assert!(parse::<V1AddUpstreamRequest>(json!({ "url": "not a url" })).is_err());
    }

    #[test]
    fn add_virtual_member_request_requires_a_member_repo_id() {
        let member: V1AddVirtualMemberRequest = parse(json!({ "memberRepoId": UUID })).unwrap();
        assert_eq!(member.member_repo_id.to_string(), UUID);
        assert!(parse::<V1AddVirtualMemberRequest>(json!({ "memberRepoId": "x" })).is_err());
    }

    // -- views ------------------------------------------------------------------

    #[test]
    fn repository_view_parses_representative_rows() {
        let repo: V1Repository = parse(json!({
            "id": UUID,
            "name": "lib",
            "moduleId": "npm",
            "kind": "hosted",
            "visibility": "private",
            "mountPath": "/npm/lib",
            "description": null,
        }))
        .unwrap();
        assert_eq!(repo.mount_path, "/npm/lib");
        assert_eq!(repo.description, None);
    }

    #[test]
    fn package_views_parse_rows() {
        let summary: V1PackageSummary =
            parse(json!({ "id": UUID, "name": "left-pad", "latestVersion": "1.0.0" })).unwrap();
        assert_eq!(summary.name, "left-pad");
        let version: V1PackageVersionSummary =
            parse(json!({ "version": "1.0.0", "sizeBytes": 10, "createdAt": TS })).unwrap();
        assert_eq!(version.version, "1.0.0");
    }

    #[test]
    fn registry_asset_parses_and_rejects_bad_digest() {
        let asset: V1RegistryAsset = parse(asset_row()).unwrap();
        assert_eq!(asset.role, "primary");
        let bad = {
            let mut row = asset_row();
            row["digest"] = json!("bad");
            row
        };
        assert!(parse::<V1RegistryAsset>(bad).is_err());
    }

    #[test]
    fn package_version_detail_nests_package_version_and_assets() {
        let detail: V1PackageVersionDetail = parse(json!({
            "package": { "id": UUID, "name": "lib" },
            "version": { "id": UUID, "version": "1.0.0", "metadata": {}, "sizeBytes": 1, "createdAt": TS },
            "assets": [asset_row()],
        }))
        .unwrap();
        assert_eq!(detail.package.name, "lib");
        assert_eq!(detail.assets.len(), 1);
    }

    #[test]
    fn artifact_views_parse_rows() {
        let artifact: V1ArtifactSummary = parse(json!({
            "id": UUID,
            "digest": DIGEST,
            "name": null,
            "version": null,
            "state": "clean",
            "policyDecision": null,
            "createdAt": TS,
        }))
        .unwrap();
        assert_eq!(artifact.state, ArtifactState::Clean);
        let finding: V1ArtifactFinding = parse(json!({
            "vulnId": "CVE-1",
            "type": "vuln",
            "severity": "high",
            "packageName": null,
            "packageVersion": null,
            "fixedVersion": null,
            "title": null,
        }))
        .unwrap();
        assert_eq!(finding.finding_type, FindingType::Vuln);
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn scan_policy_and_quota_views_parse_rows() {
        let policy: V1ScanPolicy = parse(json!({
            "id": UUID,
            "orgId": UUID,
            "repositoryPattern": "*",
            "mode": "audit",
            "blockOnSeverity": null,
            "blockOnMalware": "true",
            "denyLicenses": null,
            "maxCvss": null,
            "createdAt": TS,
            "updatedAt": TS,
        }))
        .unwrap();
        assert_eq!(policy.mode, PolicyMode::Audit);
        let quota: V1OrgQuota = parse(json!({
            "maxStorageBytes": null,
            "usedStorageBytes": 0,
            "maxArtifacts": 5,
            "usedArtifacts": 1,
        }))
        .unwrap();
        assert_eq!(quota.used_artifacts, 1);
    }

    // -- envelopes ---------------------------------------------------------------

    #[test]
    fn prebuilt_response_envelopes_parse_representative_payloads() {
        let repo = json!({
            "id": UUID,
            "name": "lib",
            "moduleId": "npm",
            "kind": "hosted",
            "visibility": "private",
            "mountPath": "/npm",
            "description": null,
        });
        let _: V1RepositoryResponse = parse(json!({ "data": repo })).unwrap();
        let _: V1RepositoryDetailResponse =
            parse(json!({ "data": { "repository": repo, "packageCount": 0 } })).unwrap();
        let _: V1RepositoryListResponse = parse(json!({
            "data": [repo],
            "pagination": { "limit": 10, "offset": 0, "total": 1 },
        }))
        .unwrap();
        let _: V1PackageListResponse = parse(json!({
            "data": [{ "id": UUID, "name": "lib", "latestVersion": null }],
            "pagination": { "limit": 10, "offset": 0, "total": 1 },
        }))
        .unwrap();
        let _: V1PackageVersionListResponse = parse(json!({
            "data": { "package": { "id": UUID, "name": "lib" }, "versions": [] },
            "pagination": { "limit": 10, "offset": 0, "total": 0 },
        }))
        .unwrap();
        let _: V1OkResponse = parse(json!({ "data": { "ok": true } })).unwrap();
        let _: V1RetentionResponse = parse(json!({ "data": { "pruned": 1 } })).unwrap();
        let retention: V1RetentionResult = parse(json!({ "pruned": 3 })).unwrap();
        assert_eq!(retention.pruned, 3);
        let _: V1AssetListResponse = parse(json!({
            "data": [],
            "pagination": { "limit": 10, "offset": 0, "total": 0 },
        }))
        .unwrap();
    }

    #[test]
    fn registry_modules_envelope_wraps_module_catalog() {
        let modules: V1RegistryModulesResponse = parse(json!({
            "data": {
                "modules": [{
                    "id": "npm",
                    "displayName": "npm",
                    "mountSegment": "npm",
                    "capabilities": {
                        "contentAddressable": true,
                        "resumableUploads": true,
                        "proxyable": true,
                        "virtualizable": false,
                    },
                }],
            }
        }))
        .unwrap();
        assert_eq!(modules.data.modules[0].id.as_str(), "npm");
        assert!(!modules.data.modules[0].capabilities.virtualizable);
    }
}
