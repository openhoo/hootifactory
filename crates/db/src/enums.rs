//! Postgres enum mirrors. Values are byte-parity with the drizzle schema
//! (`packages/db/src/schema/enums.ts`) and the vocabulary constants in
//! `packages/types/src/index.ts` / `packages/scan-core/src/index.ts`.

/// Vocabulary constants mirrored for the parity unit test below.
pub mod vocab {
    pub const REPO_KINDS: &[&str] = &["hosted", "proxy", "virtual"];
    pub const VISIBILITIES: &[&str] = &["private", "public"];
    pub const TOKEN_TYPES: &[&str] = &["personal", "robot"];
    pub const AUTH_EMAIL_TOKEN_PURPOSES: &[&str] = &["password_reset", "oidc_link"];
    pub const BLOB_STATES: &[&str] = &["active", "pending_delete"];
    pub const UPLOAD_STATES: &[&str] = &["open", "closed", "committed", "aborted"];
    pub const SCAN_STATUSES: &[&str] =
        &["pending", "running", "succeeded", "failed", "skipped_dedup"];
    pub const SCAN_TYPES: &[&str] = &["sbom", "vuln", "malware", "license", "secret"];
    pub const FINDING_TYPES: &[&str] = &["vuln", "license", "secret", "malware"];
    pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "negligible", "unknown"];
    pub const ARTIFACT_STATES: &[&str] = &["pending", "clean", "quarantined", "blocked"];
    pub const POLICY_MODES: &[&str] = &["audit", "enforce"];
    pub const AUDIT_RESULTS: &[&str] = &["allow", "deny", "success", "failure"];
}

macro_rules! pg_enum {
    (
        $(#[$meta:meta])*
        $name:ident, $type_name:literal, $vocab:expr,
        $( $variant:ident => $value:literal ),* $(,)?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, sqlx::Type)]
        #[sqlx(type_name = $type_name)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $(
                #[serde(rename = $value)]
                #[sqlx(rename = $value)]
                $variant,
            )*
        }

        impl $name {
            /// DB value as a static string.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $value, )*
                }
            }

            /// Ordered value list (parity with the TS constant).
            pub const VALUES: &'static [&'static str] = $vocab;
        }
    };
}

pg_enum!(RepoKind, "repo_kind", vocab::REPO_KINDS,
    Hosted => "hosted",
    Proxy => "proxy",
    Virtual => "virtual",
);

pg_enum!(Visibility, "visibility", vocab::VISIBILITIES,
    Private => "private",
    Public => "public",
);

pg_enum!(TokenType, "token_type", vocab::TOKEN_TYPES,
    Personal => "personal",
    Robot => "robot",
);

pg_enum!(AuthEmailTokenPurpose, "auth_email_token_purpose", vocab::AUTH_EMAIL_TOKEN_PURPOSES,
    PasswordReset => "password_reset",
    OidcLink => "oidc_link",
);

pg_enum!(BlobState, "blob_state", vocab::BLOB_STATES,
    Active => "active",
    PendingDelete => "pending_delete",
);

pg_enum!(UploadState, "upload_state", vocab::UPLOAD_STATES,
    Open => "open",
    Closed => "closed",
    Committed => "committed",
    Aborted => "aborted",
);

pg_enum!(ScanStatus, "scan_status", vocab::SCAN_STATUSES,
    Pending => "pending",
    Running => "running",
    Succeeded => "succeeded",
    Failed => "failed",
    SkippedDedup => "skipped_dedup",
);

pg_enum!(ScanType, "scan_type", vocab::SCAN_TYPES,
    Sbom => "sbom",
    Vuln => "vuln",
    Malware => "malware",
    License => "license",
    Secret => "secret",
);

pg_enum!(FindingType, "finding_type", vocab::FINDING_TYPES,
    Vuln => "vuln",
    License => "license",
    Secret => "secret",
    Malware => "malware",
);

pg_enum!(Severity, "severity", vocab::SEVERITIES,
    Critical => "critical",
    High => "high",
    Medium => "medium",
    Low => "low",
    Negligible => "negligible",
    Unknown => "unknown",
);

pg_enum!(ArtifactState, "artifact_state", vocab::ARTIFACT_STATES,
    Pending => "pending",
    Clean => "clean",
    Quarantined => "quarantined",
    Blocked => "blocked",
);

pg_enum!(PolicyMode, "policy_mode", vocab::POLICY_MODES,
    Audit => "audit",
    Enforce => "enforce",
);

pg_enum!(AuditResult, "audit_result", vocab::AUDIT_RESULTS,
    Allow => "allow",
    Deny => "deny",
    Success => "success",
    Failure => "failure",
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::to_value;

    /// Port of packages/db/src/schema/enums.test.ts: serialization values stay
    /// stable and ordered exactly like the TS vocabulary constants.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-driven test keeps complete enum vocabulary comparison together"
    )]
    fn keeps_enum_values_stable() {
        let cases: Vec<(Vec<&str>, Vec<&'static str>)> = vec![
            (
                vocab::REPO_KINDS.to_vec(),
                [RepoKind::Hosted, RepoKind::Proxy, RepoKind::Virtual]
                    .into_iter()
                    .map(|e| e.as_str())
                    .collect(),
            ),
            (
                vocab::VISIBILITIES.to_vec(),
                [Visibility::Private, Visibility::Public].into_iter().map(|e| e.as_str()).collect(),
            ),
            (
                vocab::TOKEN_TYPES.to_vec(),
                [TokenType::Personal, TokenType::Robot].into_iter().map(|e| e.as_str()).collect(),
            ),
            (
                vocab::AUTH_EMAIL_TOKEN_PURPOSES.to_vec(),
                [AuthEmailTokenPurpose::PasswordReset, AuthEmailTokenPurpose::OidcLink]
                    .into_iter()
                    .map(|e| e.as_str())
                    .collect(),
            ),
            (
                vocab::BLOB_STATES.to_vec(),
                [BlobState::Active, BlobState::PendingDelete]
                    .into_iter()
                    .map(|e| e.as_str())
                    .collect(),
            ),
            (
                vocab::UPLOAD_STATES.to_vec(),
                [
                    UploadState::Open,
                    UploadState::Closed,
                    UploadState::Committed,
                    UploadState::Aborted,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::SCAN_STATUSES.to_vec(),
                [
                    ScanStatus::Pending,
                    ScanStatus::Running,
                    ScanStatus::Succeeded,
                    ScanStatus::Failed,
                    ScanStatus::SkippedDedup,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::SCAN_TYPES.to_vec(),
                [
                    ScanType::Sbom,
                    ScanType::Vuln,
                    ScanType::Malware,
                    ScanType::License,
                    ScanType::Secret,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::FINDING_TYPES.to_vec(),
                [
                    FindingType::Vuln,
                    FindingType::License,
                    FindingType::Secret,
                    FindingType::Malware,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::SEVERITIES.to_vec(),
                [
                    Severity::Critical,
                    Severity::High,
                    Severity::Medium,
                    Severity::Low,
                    Severity::Negligible,
                    Severity::Unknown,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::ARTIFACT_STATES.to_vec(),
                [
                    ArtifactState::Pending,
                    ArtifactState::Clean,
                    ArtifactState::Quarantined,
                    ArtifactState::Blocked,
                ]
                .into_iter()
                .map(|e| e.as_str())
                .collect(),
            ),
            (
                vocab::POLICY_MODES.to_vec(),
                [PolicyMode::Audit, PolicyMode::Enforce].into_iter().map(|e| e.as_str()).collect(),
            ),
            (
                vocab::AUDIT_RESULTS.to_vec(),
                [AuditResult::Allow, AuditResult::Deny, AuditResult::Success, AuditResult::Failure]
                    .into_iter()
                    .map(|e| e.as_str())
                    .collect(),
            ),
        ];
        for (expected, actual) in cases {
            assert_eq!(expected, actual);
        }
    }

    #[test]
    fn serializes_to_db_values() {
        assert_eq!(
            to_value(BlobState::PendingDelete).ok().and_then(|v| v.as_str().map(str::to_owned)),
            Some("pending_delete".to_owned())
        );
        assert_eq!(
            to_value(AuthEmailTokenPurpose::OidcLink)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned)),
            Some("oidc_link".to_owned())
        );
    }
}
