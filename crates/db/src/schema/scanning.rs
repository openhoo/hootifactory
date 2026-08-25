//! Row structs for artifacts / scan outbox / scans / findings / policies.

use super::tenancy::row;
use crate::enums::{ArtifactState, FindingType, PolicyMode, ScanStatus, ScanType, Severity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Telemetry context carrier on `scan_outbox.telemetry` (structural mirror of
/// observability's carrier so the db crate stays observability-free).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelemetryContextCarrier {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<std::collections::HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
}

row! {
    /// A scannable registry artifact keyed by digest.
    ArtifactRow {
        id: Uuid,
        org_id: Uuid,
        repository_id: Uuid,
        digest: String,
        media_type: Option<String>,
        name: Option<String>,
        version: Option<String>,
        #[sqlx(json)]
        state: ArtifactState,
        policy_decision: Option<serde_json::Value>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Durable scan intent claimed by the scan worker (SKIP LOCKED loop).
    ScanOutboxRow {
        id: Uuid,
        artifact_id: Uuid,
        status: String,
        attempts: i32,
        next_attempt_at: DateTime<Utc>,
        locked_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
        #[sqlx(json)]
        telemetry: Option<TelemetryContextCarrier>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// One scanner run at a specific scanner+DB version, deduped per artifact.
    ScanRow {
        id: Uuid,
        artifact_id: Uuid,
        blob_digest: String,
        #[sqlx(json)]
        scan_type: ScanType,
        scanner: String,
        scanner_version: String,
        db_version: String,
        #[sqlx(json)]
        status: ScanStatus,
        sbom_json: Option<serde_json::Value>,
        sbom_native_json: Option<serde_json::Value>,
        raw_result_ref: Option<String>,
        error: Option<String>,
        started_at: Option<DateTime<Utc>>,
        finished_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Normalized finding produced by a scan run.
    FindingRow {
        id: Uuid,
        scan_id: Uuid,
        artifact_id: Uuid,
        #[sqlx(json)]
        r#type: FindingType,
        vuln_id: Option<String>,
        aliases: Option<Vec<String>>,
        purl: Option<String>,
        package_name: Option<String>,
        package_version: Option<String>,
        #[sqlx(json)]
        severity: Severity,
        cvss_score: Option<f64>,
        fixed_version: Option<String>,
        title: Option<String>,
        description: Option<String>,
        data: Option<serde_json::Value>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Per-org/repo scan gating policy (audit serves now; enforce blocks).
    ScanPolicyRow {
        id: Uuid,
        org_id: Uuid,
        repository_pattern: String,
        #[sqlx(json)]
        mode: PolicyMode,
        block_on_severity: Option<Severity>,
        block_on_malware: String,
        deny_licenses: Option<Vec<String>>,
        max_cvss: Option<f64>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}
