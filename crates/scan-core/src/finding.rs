//! Normalized scanner findings — port of `FINDING_TYPES`,
//! `NormalizedFinding`, `SbomComponent`, and `findingKey()` from
//! `packages/scan-core/src/index.ts` (lines 66–67, 132–158).

use serde::{Deserialize, Serialize};

use crate::severity::Severity;

/// Finding categories, order copied from TS `FINDING_TYPES`.
pub const FINDING_TYPES: [FindingType; 4] =
    [FindingType::Vuln, FindingType::License, FindingType::Secret, FindingType::Malware];

/// Wire values feed the DB `finding_type` enum and `/api/v1`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingType {
    Vuln,
    License,
    Secret,
    Malware,
}

impl FindingType {
    pub const fn as_str(self) -> &'static str {
        match self {
            FindingType::Vuln => "vuln",
            FindingType::License => "license",
            FindingType::Secret => "secret",
            FindingType::Malware => "malware",
        }
    }
}

/// Scanner output normalized to the shared taxonomy.
///
/// JSON keys are camelCase to stay byte-compatible with the TypeScript wire
/// shape (`vulnId`, `packageName`, …); absent optionals are omitted, matching
/// TS objects whose `undefined` fields disappear under `JSON.stringify`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedFinding {
    #[serde(rename = "type")]
    pub r#type: FindingType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Free-form scanner payload (`data?: Record<string, unknown>` in TS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// SBOM component extracted from a scanned artifact (TS `SbomComponent`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomComponent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub licenses: Vec<String>,
}

/// Dedupe key for a finding across scanners.
///
/// Port of `findingKey`: `${type}:${vulnId ?? title ?? ""}:${purl ?? packageName ?? ""}`.
#[must_use]
pub fn finding_key(finding: &NormalizedFinding) -> String {
    format!(
        "{}:{}:{}",
        finding.r#type.as_str(),
        finding.vuln_id.as_deref().or(finding.title.as_deref()).unwrap_or(""),
        finding.purl.as_deref().or(finding.package_name.as_deref()).unwrap_or(""),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn bare_finding() -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: None,
            aliases: None,
            purl: None,
            package_name: None,
            package_version: None,
            severity: Severity::Unknown,
            cvss_score: None,
            fixed_version: None,
            title: None,
            description: None,
            data: None,
        }
    }

    fn vuln_finding() -> NormalizedFinding {
        NormalizedFinding {
            r#type: FindingType::Vuln,
            vuln_id: Some("CVE-1".into()),
            aliases: None,
            purl: Some("pkg:npm/example@1.0.0".into()),
            package_name: None,
            package_version: None,
            severity: Severity::High,
            cvss_score: None,
            fixed_version: None,
            title: None,
            description: None,
            data: None,
        }
    }

    #[test]
    fn builds_stable_finding_dedupe_keys() {
        // Ported assertion 1: vulnId wins over title, purl over packageName.
        assert_eq!(finding_key(&vuln_finding()), "vuln:CVE-1:pkg:npm/example@1.0.0");

        // Ported assertion 2: malware findings key off title + packageName.
        let malware = NormalizedFinding {
            r#type: FindingType::Malware,
            title: Some("EICAR".into()),
            package_name: Some("payload".into()),
            severity: Severity::Critical,
            ..bare_finding()
        };
        assert_eq!(finding_key(&malware), "malware:EICAR:payload");

        // Empty fallbacks collapse to empty segments (TS `?? ""`).
        let bare = NormalizedFinding { severity: Severity::Low, ..bare_finding() };
        assert_eq!(finding_key(&bare), "vuln::");
    }

    #[test]
    fn finding_types_constant_is_stable() {
        assert_eq!(
            FINDING_TYPES.map(FindingType::as_str),
            ["vuln", "license", "secret", "malware"]
        );
    }

    #[test]
    fn serializes_camel_case_wire_shape_and_omits_absent_optionals() {
        // packageName must appear camelCased; None fields must NOT appear
        // (TS undefined fields vanish under JSON.stringify).
        let json = serde_json::to_value(vuln_finding()).ok().unwrap();
        let object = json.as_object().unwrap();
        assert_eq!(object.get("type"), Some(&serde_json::json!("vuln")));
        assert_eq!(object.get("severity"), Some(&serde_json::json!("high")));
        assert_eq!(object.get("vulnId"), Some(&serde_json::json!("CVE-1")));
        assert_eq!(object.get("purl"), Some(&serde_json::json!("pkg:npm/example@1.0.0")));
        assert!(object.get("package_name").is_none());
        assert!(object.get("aliases").is_none());
        assert!(object.get("cvssScore").is_none());
    }

    #[test]
    fn deserializes_partial_wire_objects_with_optional_defaults() {
        let finding: NormalizedFinding = serde_json::from_value(serde_json::json!({
            "type": "vuln",
            "severity": "high",
            "cvssScore": 7.5,
            "data": {"ranges": []},
        }))
        .unwrap();
        assert_eq!(finding.r#type, FindingType::Vuln);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.cvss_score, Some(7.5));
        assert_eq!(finding.data.as_ref(), Some(&serde_json::json!({"ranges": []})));
        assert_eq!(finding.vuln_id, None);
        assert_eq!(finding.package_name, None);

        // Strict taxonomy: unknown type/severity labels are rejected, not folded.
        assert!(
            serde_json::from_value::<NormalizedFinding>(serde_json::json!({
                "type": "dependency", "severity": "moderate"
            }))
            .is_err()
        );
    }

    #[test]
    fn sbom_component_parses_minimal_shapes() {
        let component: SbomComponent =
            serde_json::from_value(serde_json::json!({"name": "react", "licenses": ["MIT"]}))
                .unwrap();
        assert_eq!(component.name, "react");
        assert_eq!(component.licenses, ["MIT"]);
        assert_eq!(component.purl, None);
        assert_eq!(component.r#type, None);
    }
}
