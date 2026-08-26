//! Scan-outbox row helpers — port of `apps/scan-worker/src/scan-outbox-rows.ts`.
//!
//! The claim query returns raw rows; this module normalizes them into
//! [`ClaimedScanIntent`] values and builds the optimistic-concurrency WHERE
//! fragment every terminal outbox write is gated on.

/// A claimed scan intent (`ClaimedScanIntent`).
///
/// `attempts` doubles as the optimistic-concurrency claim token: a terminal
/// write finalizes a row only while it is still `processing` at this exact
/// attempt. Unlike `locked_at`, attempts is an integer, immune to the
/// microsecond-vs-millisecond precision loss that breaks timestamptz equality
/// round-trips.
#[derive(Clone, Debug)]
pub struct ClaimedScanIntent {
    pub id: uuid::Uuid,
    pub artifact_id: uuid::Uuid,
    pub attempts: i32,
    /// Publish-time telemetry context restored around the per-artifact scan
    /// span so publish→scan traces link (issue #341). Absent when the row was
    /// enqueued outside a traced request or the stored carrier is malformed.
    pub telemetry: Option<observability::TelemetryContextCarrier>,
}

#[cfg(test)]
#[derive(Debug, serde::Deserialize)]
struct ClaimRow {
    id: uuid::Uuid,
    #[serde(rename = "artifactId")]
    artifact_id: uuid::Uuid,
    attempts: Option<serde_json::Value>,
    telemetry: Option<serde_json::Value>,
}

/// Parse the telemetry jsonb defensively (`telemetryCarrier`): best-effort
/// linkage, so a malformed value must degrade to "no carrier" rather than fail
/// the claim and block the scan itself.
pub(crate) fn telemetry_carrier(
    value: Option<&serde_json::Value>,
) -> Option<observability::TelemetryContextCarrier> {
    let value = value?;
    let trace = value.get("trace").and_then(|t| {
        serde_json::from_value::<std::collections::HashMap<String, String>>(t.clone()).ok()
    });
    let request_id = value.get("requestId").and_then(serde_json::Value::as_str).map(str::to_owned);
    let correlation_id =
        value.get("correlationId").and_then(serde_json::Value::as_str).map(str::to_owned);
    if trace.is_none() && request_id.is_none() && correlation_id.is_none() {
        return None;
    }
    Some(observability::TelemetryContextCarrier { trace, request_id, correlation_id })
}

#[cfg(test)]
fn claimed_row(row: &serde_json::Value) -> Option<ClaimedScanIntent> {
    let parsed: ClaimRow = serde_json::from_value(row.clone()).ok()?;
    // TS parity: attempts must parse to a finite number; the SQL always binds
    // the integer column, so any non-numeric payload is treated as malformed.
    let attempts = parsed.attempts.as_ref().and_then(|a| match a {
        serde_json::Value::Number(n) => n.as_i64().map(|n| i32::try_from(n).ok()),
        serde_json::Value::String(s) => s.parse::<i64>().ok().map(|n| i32::try_from(n).ok()),
        _ => None,
    })??;
    Some(ClaimedScanIntent {
        id: parsed.id,
        artifact_id: parsed.artifact_id,
        attempts,
        telemetry: telemetry_carrier(parsed.telemetry.as_ref()),
    })
}

/// Normalize raw claim-query rows into intents, dropping malformed rows
/// (`claimedScanIntentsFromExecute`).
#[must_use]
#[cfg(test)]
pub(crate) fn claimed_scan_intents_from_rows(rows: &[serde_json::Value]) -> Vec<ClaimedScanIntent> {
    rows.iter().filter_map(claimed_row).collect()
}

/// The optimistic-concurrency WHERE clause for terminal scan-outbox writes as
/// raw SQL text with `$1`=id, `$2`=status('processing'), `$3`=attempts binds
/// (`claimedAttemptFilter`). A worker may finalize a row only if it is still
/// the exact attempt it claimed; a stale worker's UPDATE matches nothing and
/// cannot clobber a newer attempt or a re-requested rescan.
pub const CLAIMED_ATTEMPT_FILTER_SQL: &str = "\
id = $1 and status = $2 and attempts = $3";
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(s: &str) -> uuid::Uuid {
        s.parse().expect("uuid")
    }

    // Parity: scan-outbox-rows.test.ts "normalizes claimed scan intents".
    #[test]
    fn normalizes_claimed_intents_from_raw_rows() {
        let rows = [
            json!({ "id": id("00000000-0000-0000-0000-000000000001"), "artifactId": id("00000000-0000-0000-0000-00000000000a"), "attempts": 1 }),
            json!({ "id": id("00000000-0000-0000-0000-000000000002"), "artifactId": id("00000000-0000-0000-0000-00000000000b"), "attempts": 2 }),
        ];
        let intents = claimed_scan_intents_from_rows(&rows);
        assert_eq!(intents.len(), 2);
        assert_eq!(intents[1].attempts, 2);
    }

    // Parity: "parses the telemetry carrier stamped on the row at publish time".
    #[test]
    fn parses_publish_time_telemetry_carrier() {
        let rows = [json!({
            "id": id("00000000-0000-0000-0000-000000000001"),
            "artifactId": id("00000000-0000-0000-0000-00000000000a"),
            "attempts": 1,
            "telemetry": {
                "trace": { "traceparent": "00-abc-def-01" },
                "requestId": "req-1",
                "correlationId": "corr-1",
            },
        })];
        let intents = claimed_scan_intents_from_rows(&rows);
        let carrier = intents[0].telemetry.as_ref().expect("carrier");
        assert_eq!(carrier.request_id.as_deref(), Some("req-1"));
        assert_eq!(carrier.correlation_id.as_deref(), Some("corr-1"));
    }

    // Parity: "degrades absent/malformed/empty telemetry to no carrier without
    // dropping the row".
    #[test]
    fn degrades_bad_telemetry_without_dropping_the_row() {
        let rows = [
            json!({ "id": id("00000000-0000-0000-0000-000000000001"), "artifactId": id("00000000-0000-0000-0000-00000000000a"), "attempts": 1, "telemetry": serde_json::Value::Null }),
            json!({ "id": id("00000000-0000-0000-0000-000000000002"), "artifactId": id("00000000-0000-0000-0000-00000000000b"), "attempts": 1, "telemetry": "trace-me" }),
            json!({ "id": id("00000000-0000-0000-0000-000000000003"), "artifactId": id("00000000-0000-0000-0000-00000000000c"), "attempts": 1, "telemetry": { "trace": { "k": 5 } } }),
            json!({ "id": id("00000000-0000-0000-0000-000000000004"), "artifactId": id("00000000-0000-0000-0000-00000000000d"), "attempts": 1, "telemetry": {} }),
        ];
        let intents = claimed_scan_intents_from_rows(&rows);
        assert_eq!(intents.len(), 4);
        assert!(intents.iter().all(|i| i.telemetry.is_none()));
    }

    // Parity: "drops malformed execute rows".
    #[test]
    fn drops_malformed_rows() {
        let rows = [
            json!({ "artifactId": id("00000000-0000-0000-0000-00000000000a"), "attempts": 1 }),
            json!({ "id": id("00000000-0000-0000-0000-000000000002"), "attempts": 1 }),
            json!({ "id": id("00000000-0000-0000-0000-000000000003"), "artifactId": id("00000000-0000-0000-0000-00000000000c"), "attempts": "not-a-number" }),
            serde_json::Value::Null,
        ];
        assert!(claimed_scan_intents_from_rows(&rows).is_empty());
    }

    // Parity: claimedAttemptFilter SQL-text assertions ("gates terminal writes on
    // id, processing status, and the claimed attempts").
    #[test]
    fn attempt_filter_gates_on_id_status_and_attempts() {
        let sql = CLAIMED_ATTEMPT_FILTER_SQL;
        assert!(sql.contains("id = $1"));
        assert!(sql.contains("status = $2"));
        assert!(sql.contains("attempts = $3"));
    }
}
