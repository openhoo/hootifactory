//! Side-effect-free scanning domain types + pure helpers (used by the worker + API).
//!
//! Rust port of `packages/scan-core/src/index.ts`. Pure crate: no DB, no HTTP,
//! no async runtime — only `serde`, `serde_json`, and `regex`.
#![forbid(unsafe_code)]

mod finding;
mod guards;
mod policy;
mod severity;
mod status;

pub use finding::{FINDING_TYPES, FindingType, NormalizedFinding, SbomComponent, finding_key};
pub use guards::{JsonRecord, StringRecord, as_record, as_string, as_string_record};
pub use policy::{
    ScanPolicyPattern, is_valid_repository_pattern, repository_pattern_matches, resolve_scan_policy,
};
pub use severity::{SEVERITIES, Severity, max_severity, normalize_severity, severity_order};
pub use status::{
    ARTIFACT_STATES, ArtifactState, POLICY_MODES, PolicyMode, SCAN_OUTBOX_STATUSES, SCAN_STATUSES,
    SCAN_TYPES, ScanOutboxStatus, ScanStatus, ScanType,
};
