//! Scan-lifecycle vocabulary — port of `SCAN_STATUS*`, `SCAN_TYPE*`,
//! `SCAN_OUTBOX_STATUS*`, `ARTIFACT_STATE*`, and `POLICY_MODES` from
//! `packages/scan-core/src/index.ts` (lines 69–130).
//!
//! These strings feed DB enum columns AND `/api/v1` wire payloads; the serde
//! representation MUST stay lowercase-exact per member.

use serde::{Deserialize, Serialize};

/// Scan run lifecycle. TS key `skippedDedup` maps to wire value
/// `"skipped_dedup"`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    #[serde(rename = "skipped_dedup")]
    SkippedDedup,
}

impl ScanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Pending => "pending",
            ScanStatus::Running => "running",
            ScanStatus::Succeeded => "succeeded",
            ScanStatus::Failed => "failed",
            ScanStatus::SkippedDedup => "skipped_dedup",
        }
    }
}

/// Member order copied from the TS `SCAN_STATUSES` array.
pub const SCAN_STATUSES: [ScanStatus; 5] = [
    ScanStatus::Pending,
    ScanStatus::Running,
    ScanStatus::Succeeded,
    ScanStatus::Failed,
    ScanStatus::SkippedDedup,
];

/// Scanner kinds. TS key `vulnerability` maps to wire value `"vuln"`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanType {
    Sbom,
    Vuln,
    Malware,
    License,
    Secret,
}

impl ScanType {
    pub const fn as_str(self) -> &'static str {
        match self {
            ScanType::Sbom => "sbom",
            ScanType::Vuln => "vuln",
            ScanType::Malware => "malware",
            ScanType::License => "license",
            ScanType::Secret => "secret",
        }
    }
}

/// Member order copied from the TS `SCAN_TYPES` array.
pub const SCAN_TYPES: [ScanType; 5] =
    [ScanType::Sbom, ScanType::Vuln, ScanType::Malware, ScanType::License, ScanType::Secret];

/// Outbox row lifecycle.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanOutboxStatus {
    Pending,
    Processing,
    Succeeded,
    Failed,
}

impl ScanOutboxStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            ScanOutboxStatus::Pending => "pending",
            ScanOutboxStatus::Processing => "processing",
            ScanOutboxStatus::Succeeded => "succeeded",
            ScanOutboxStatus::Failed => "failed",
        }
    }
}

/// Member order copied from the TS `SCAN_OUTBOX_STATUSES` array.
pub const SCAN_OUTBOX_STATUSES: [ScanOutboxStatus; 4] = [
    ScanOutboxStatus::Pending,
    ScanOutboxStatus::Processing,
    ScanOutboxStatus::Succeeded,
    ScanOutboxStatus::Failed,
];

/// Post-policy artifact disposition.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactState {
    Pending,
    Clean,
    Quarantined,
    Blocked,
}

impl ArtifactState {
    pub const fn as_str(self) -> &'static str {
        match self {
            ArtifactState::Pending => "pending",
            ArtifactState::Clean => "clean",
            ArtifactState::Quarantined => "quarantined",
            ArtifactState::Blocked => "blocked",
        }
    }
}

/// Member order copied from the TS `ARTIFACT_STATES` array.
pub const ARTIFACT_STATES: [ArtifactState; 4] = [
    ArtifactState::Pending,
    ArtifactState::Clean,
    ArtifactState::Quarantined,
    ArtifactState::Blocked,
];

/// Repository scan-policy mode (`audit` quarantines, `enforce` blocks).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Audit,
    Enforce,
}

impl PolicyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            PolicyMode::Audit => "audit",
            PolicyMode::Enforce => "enforce",
        }
    }
}

/// Member order copied from the TS `POLICY_MODES` array.
pub const POLICY_MODES: [PolicyMode; 2] = [PolicyMode::Audit, PolicyMode::Enforce];

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn keeps_scan_domain_enum_constants_stable() {
        // Assertions ported 1:1 from index.test.ts.
        assert_eq!(
            SCAN_STATUSES.map(ScanStatus::as_str),
            ["pending", "running", "succeeded", "failed", "skipped_dedup"]
        );
        assert_eq!(ScanStatus::SkippedDedup.as_str(), "skipped_dedup");
        assert_eq!(
            SCAN_TYPES.map(ScanType::as_str),
            ["sbom", "vuln", "malware", "license", "secret"]
        );
        assert_eq!(ScanType::Vuln.as_str(), "vuln");
        assert_eq!(
            SCAN_OUTBOX_STATUSES.map(ScanOutboxStatus::as_str),
            ["pending", "processing", "succeeded", "failed"]
        );
        assert_eq!(ScanOutboxStatus::Processing.as_str(), "processing");
        assert_eq!(
            ARTIFACT_STATES.map(ArtifactState::as_str),
            ["pending", "clean", "quarantined", "blocked"]
        );
        assert_eq!(ArtifactState::Quarantined.as_str(), "quarantined");
        assert_eq!(POLICY_MODES.map(PolicyMode::as_str), ["audit", "enforce"]);
    }

    #[test]
    fn serde_roundtrip_uses_exact_db_and_wire_literals() {
        // Each enum kind must serialize to its exact DB/wire literal AND
        // parse back from that literal (both directions, DB enum parity).
        assert_eq!(
            serde_json::to_value(ScanStatus::SkippedDedup).unwrap(),
            serde_json::json!("skipped_dedup")
        );
        assert_eq!(
            serde_json::from_value::<ScanStatus>(serde_json::json!("skipped_dedup")).unwrap(),
            ScanStatus::SkippedDedup
        );

        assert_eq!(
            serde_json::to_value(ScanStatus::Running).unwrap(),
            serde_json::json!("running")
        );
        assert_eq!(
            serde_json::from_value::<ScanStatus>(serde_json::json!("running")).unwrap(),
            ScanStatus::Running
        );

        assert_eq!(serde_json::to_value(ScanType::Vuln).unwrap(), serde_json::json!("vuln"));
        assert_eq!(
            serde_json::from_value::<ScanType>(serde_json::json!("vuln")).unwrap(),
            ScanType::Vuln
        );

        assert_eq!(
            serde_json::to_value(ScanOutboxStatus::Processing).unwrap(),
            serde_json::json!("processing")
        );
        assert_eq!(
            serde_json::from_value::<ScanOutboxStatus>(serde_json::json!("processing")).unwrap(),
            ScanOutboxStatus::Processing
        );

        assert_eq!(
            serde_json::to_value(ArtifactState::Quarantined).unwrap(),
            serde_json::json!("quarantined")
        );
        assert_eq!(
            serde_json::from_value::<ArtifactState>(serde_json::json!("quarantined")).unwrap(),
            ArtifactState::Quarantined
        );

        assert_eq!(
            serde_json::to_value(PolicyMode::Enforce).unwrap(),
            serde_json::json!("enforce")
        );
        assert_eq!(
            serde_json::from_value::<PolicyMode>(serde_json::json!("enforce")).unwrap(),
            PolicyMode::Enforce
        );
    }

    #[test]
    fn serde_rejects_non_canonical_spellings() {
        // `normalizeSeverity` folds aliases; serde must NOT (DB enum parity).
        assert!(serde_json::from_value::<ScanStatus>(serde_json::json!("skippeddedup")).is_err());
        assert!(serde_json::from_value::<ScanType>(serde_json::json!("vulnerability")).is_err());
    }
}
