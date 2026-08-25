//! Canonical severity scale — port of the severity half of
//! `packages/scan-core/src/index.ts` (lines 29–64).

use serde::{Deserialize, Serialize};

/// Canonical scanner severities, order copied from TS `SEVERITIES`.
pub const SEVERITIES: [Severity; 6] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Negligible,
    Severity::Unknown,
];

/// Canonical severity label (`critical` | `high` | … | `unknown`).
///
/// These strings feed DB enum columns and `/api/v1` wire payloads; the serde
/// representation MUST stay lowercase-exact.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Negligible,
    Unknown,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Negligible => "negligible",
            Severity::Unknown => "unknown",
        }
    }
}

/// Ranking copied verbatim from TS `SEVERITY_ORDER` (higher number wins).
pub const fn severity_order(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 5,
        Severity::High => 4,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Negligible => 1,
        Severity::Unknown => 0,
    }
}

/// Port of `maxSeverity`: ties return `a` (`>=` comparison in TS).
#[must_use]
pub const fn max_severity(a: Severity, b: Severity) -> Severity {
    if severity_order(a) >= severity_order(b) { a } else { b }
}

/// Map a scanner's severity label to our canonical scale.
///
/// Port of `normalizeSeverity`; the TS `(raw ?? "")` fallback means empty input
/// normalizes to [`Severity::Unknown`] (callers pass `raw.unwrap_or_default()`).
#[must_use]
pub fn normalize_severity(raw: &str) -> Severity {
    // TS `toLowerCase()` is Unicode-aware; mirror it instead of ASCII-only folding.
    match raw.to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        "negligible" | "info" | "informational" => Severity::Negligible,
        _ => Severity::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severities_constant_is_stable() {
        // TS: expect(SEVERITIES).toEqual(["critical","high","medium","low","negligible","unknown"])
        assert_eq!(
            SEVERITIES.map(Severity::as_str),
            ["critical", "high", "medium", "low", "negligible", "unknown"]
        );
    }

    #[test]
    fn severity_order_ranking_matches_ts_table() {
        let expected = [
            (Severity::Critical, 5u8),
            (Severity::High, 4),
            (Severity::Medium, 3),
            (Severity::Low, 2),
            (Severity::Negligible, 1),
            (Severity::Unknown, 0),
        ];
        for (severity, rank) in expected {
            assert_eq!(severity_order(severity), rank);
        }
    }

    #[test]
    fn normalizes_scanner_severity_labels_to_the_canonical_scale() {
        // Matrix ported from index.test.ts plus case-folding/empty-input edges.
        for (raw, expected) in [
            ("CRITICAL", Severity::Critical),
            ("critical", Severity::Critical),
            ("HIGH", Severity::High),
            ("medium", Severity::Medium),
            ("moderate", Severity::Medium),
            ("low", Severity::Low),
            ("negligible", Severity::Negligible),
            ("info", Severity::Negligible),
            ("informational", Severity::Negligible),
            ("", Severity::Unknown), // TS: (raw ?? "") hits the default branch
            ("not-a-real-severity", Severity::Unknown),
        ] {
            assert_eq!(normalize_severity(raw), expected, "input {raw:?}");
        }
    }

    #[test]
    fn selects_the_higher_severity() {
        // Ported assertions.
        assert_eq!(max_severity(Severity::Low, Severity::High), Severity::High);
        assert_eq!(max_severity(Severity::Critical, Severity::Medium), Severity::Critical);
        assert_eq!(max_severity(Severity::Unknown, Severity::Negligible), Severity::Negligible);
        // Locks the TS `>=` tie behavior (first argument wins).
        assert_eq!(max_severity(Severity::High, Severity::High), Severity::High);
        assert_eq!(max_severity(Severity::Low, Severity::Critical), Severity::Critical);
    }

    #[test]
    fn severity_serde_stays_lowercase_wire_exact() {
        assert_eq!(
            serde_json::to_value(Severity::Critical).ok(),
            Some(serde_json::json!("critical"))
        );
        assert_eq!(
            serde_json::from_value::<Severity>(serde_json::json!("negligible")).ok(),
            Some(Severity::Negligible)
        );
        assert!(
            serde_json::from_value::<Severity>(serde_json::json!("MODERATE")).is_err(),
            "wire deserialization stays strict, unlike normalize_severity"
        );
    }
}
