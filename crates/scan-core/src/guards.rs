//! Loose JSON-object guards — port of `JsonRecordSchema` / `StringRecordSchema`
//! / `asRecord` / `asStringRecord` / `asString` from
//! `packages/scan-core/src/index.ts` (lines 4–27).

use std::collections::BTreeMap;

use serde_json::Value;

/// `z.record(z.string(), z.unknown())`: an object with arbitrary values.
pub type JsonRecord = serde_json::Map<String, Value>;

/// `z.record(z.string(), z.string())`: an object with string values only.
/// `BTreeMap` keeps iteration deterministic regardless of input ordering.
pub type StringRecord = BTreeMap<String, String>;

/// Port of `asRecord(value): JsonRecord | null`.
///
/// Accepts only JSON objects — arrays, primitives, and `null` return `None`
/// (zod's `z.record` rejects arrays exactly like this).
#[must_use]
pub fn as_record(value: &Value) -> Option<&JsonRecord> {
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Port of `asStringRecord(value): StringRecord`.
///
/// Non-object input yields an empty record; object input keeps ONLY entries
/// whose value is a string (including empty strings, like TS `z.string()`).
#[must_use]
pub fn as_string_record(value: &Value) -> StringRecord {
    let mut out = StringRecord::new();
    if let Value::Object(map) = value {
        for (key, item) in map {
            if let Value::String(text) = item {
                out.insert(key.clone(), text.clone());
            }
        }
    }
    out
}

/// Port of `asString(value): string | undefined` — non-empty strings only.
#[must_use]
pub fn as_string(value: &Value) -> Option<&str> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_scanner_json_object_helpers() {
        // Assertions ported 1:1 from index.test.ts ("validates scanner JSON
        // object helpers with Zod").
        assert_eq!(
            as_record(&json!({ "matches": [] })),
            Some(json!({ "matches": [] }).as_object().expect("literal is an object"))
        );
        assert_eq!(as_record(&json!(["matches"])), None, "arrays are rejected");
        assert_eq!(as_record(&Value::Null), None);

        assert_eq!(as_string(&json!("CVE-1")), Some("CVE-1"));
        assert_eq!(as_string(&json!("")), None);
        assert_eq!(as_string(&json!(123)), None);

        assert_eq!(
            as_string_record(&json!({ "react": "^19.0.0" })),
            BTreeMap::from([("react".into(), "^19.0.0".into())])
        );
        assert_eq!(
            as_string_record(&json!({ "react": 19, "zod": "^4.4.3" })),
            BTreeMap::from([("zod".into(), "^4.4.3".into())])
        );
    }

    #[test]
    fn string_record_keeps_empty_strings_but_drops_nested_objects() {
        // TS `StringValueSchema` is plain `z.string()` — "" passes.
        assert_eq!(
            as_string_record(&json!({ "a": "", "b": {"c": "d"} })),
            BTreeMap::from([("a".into(), "".into())])
        );
    }
}
