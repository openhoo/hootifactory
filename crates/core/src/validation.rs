//! JSON validation helpers: record guards, safe parsing, and registry input
//! normalization.
//!
//! Adapted port of `packages/core/src/validation.ts`. The TS source leans on
//! zod schemas; the Rust equivalent validates `serde_json::Value` through
//! caller-supplied validator functions and produces [`RegistryError`] with
//! identical default status/code/message.

use serde_json::{Map, Value};

use crate::errors::{RegistryError, RegistryErrorCode};

/// A JSON object (`z.record(z.string(), z.unknown())` equivalent).
pub type JsonRecord = Map<String, Value>;

/// Error from [`safe_json_parse`] (the TS discriminated `{ success: false,
/// error }` shape becomes a typed `Result`).
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct JsonParseError(#[from] serde_json::Error);

impl JsonParseError {
    /// The underlying serde error, standing in for the TS `SyntaxError`.
    pub fn inner(&self) -> &serde_json::Error {
        &self.0
    }
}

/// Parse JSON text into a `Result`, never panicking on malformed input.
pub fn safe_json_parse(text: &str) -> Result<Value, JsonParseError> {
    Ok(serde_json::from_str(text)?)
}

/// Parse JSON text and validate it in one step; returns `None` when either
/// stage fails (`parseJsonWithSchema` equivalent).
pub fn parse_json_with_schema<T>(
    validate: impl Fn(&Value) -> Result<T, Value>,
    text: &str,
) -> Option<T> {
    let decoded = match safe_json_parse(text) {
        Ok(value) => value,
        Err(_) => return None,
    };
    validate(&decoded).ok()
}

/// Borrow the value as a JSON object, or `None` for any other JSON type.
pub fn as_json_record(value: &Value) -> Option<&JsonRecord> {
    value.as_object()
}

/// Like [`as_json_record`] but falling back to an empty object.
pub fn json_record_or_empty(value: &Value) -> JsonRecord {
    as_json_record(value).cloned().unwrap_or_default()
}

/// Options overriding the [`parse_registry_input`] failure shape.
#[derive(Debug, Clone, Default)]
pub struct ParseRegistryInputOpts {
    pub status: Option<http::StatusCode>,
    pub code: Option<RegistryErrorCode>,
    pub message: Option<String>,
}

/// Validate untrusted input against a caller-supplied hook, throwing a
/// [`RegistryError`] (default: 400 / UNSUPPORTED / "invalid request") whose
/// detail carries the validator's structured issue payload.
pub fn parse_registry_input<T>(
    validate: impl Fn(&Value) -> Result<T, Value>,
    input: &Value,
    opts: ParseRegistryInputOpts,
) -> Result<T, RegistryError> {
    match validate(input) {
        Ok(data) => Ok(data),
        Err(detail) => Err(RegistryError::new(
            opts.status.unwrap_or(http::StatusCode::BAD_REQUEST),
            opts.code.unwrap_or(RegistryErrorCode::Unsupported),
            opts.message.as_deref().unwrap_or("invalid request"),
        )
        .with_detail(detail)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_plain_json_records_and_rejects_non_records() {
        assert_eq!(
            as_json_record(&json!({"a": 1, "b": "two"})).cloned(),
            Some(json!({"a": 1, "b": "two"}).as_object().cloned().unwrap_or_default())
        );
        assert!(as_json_record(&Value::Null).is_none());
        assert!(as_json_record(&json!(["not", "a", "record"])).is_none());
        assert!(as_json_record(&json!("not a record")).is_none());
    }

    #[test]
    fn provides_empty_object_fallback_for_optional_records() {
        assert_eq!(
            json_record_or_empty(&json!({"nested": {"ok": true}})),
            json!({"nested": {"ok": true}}).as_object().cloned().unwrap_or_default()
        );
        assert!(json_record_or_empty(&Value::Null).is_empty());
    }

    #[test]
    fn parses_json_with_a_discriminated_result() {
        assert_eq!(
            safe_json_parse("{\"ok\":true}")
                .map(|v| v == json!({"ok": true}))
                .map_err(|e| e.to_string()),
            Ok(true)
        );
        let malformed = safe_json_parse("{");
        assert!(malformed.is_err());
    }

    #[test]
    fn parses_json_through_a_validator_without_throwing() {
        let strict = |v: &Value| -> Result<bool, Value> {
            let obj = v.as_object().ok_or_else(|| json!({"issue": "not a record"}))?;
            if obj.len() != 1 || !obj.contains_key("ok") {
                return Err(json!({"issue": "unknown fields"}));
            }
            obj.get("ok")
                .and_then(Value::as_bool)
                .ok_or_else(|| json!({"issue": "ok must be bool"}))
        };

        assert_eq!(parse_json_with_schema(strict, "{\"ok\":true}"), Some(true));
        assert_eq!(parse_json_with_schema(strict, "{\"ok\":\"yes\"}"), None);
        assert_eq!(parse_json_with_schema(strict, "{"), None);
    }

    fn name_validator(v: &Value) -> Result<String, Value> {
        let name = v.as_object().and_then(|o| o.get("name")).and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            return Err(json!({"properties": {"name": {"message": "min 1"}}}));
        }
        Ok(name.to_owned())
    }

    #[test]
    fn returns_parsed_data_for_valid_input() {
        let parsed = parse_registry_input(
            name_validator,
            &json!({"name": "pkg"}),
            ParseRegistryInputOpts::default(),
        )
        .unwrap_or_else(|e| panic!("valid input rejected: {e}"));
        assert_eq!(parsed, "pkg");
    }

    #[test]
    fn throws_registry_error_with_defaults_for_invalid_input() {
        let err = match parse_registry_input(
            name_validator,
            &json!({"name": ""}),
            ParseRegistryInputOpts::default(),
        ) {
            Err(e) => e,
            Ok(_) => panic!("invalid input accepted"),
        };
        assert_eq!(err.status, http::StatusCode::BAD_REQUEST);
        assert_eq!(err.code, RegistryErrorCode::Unsupported);
        assert_eq!(err.message, "invalid request");
        assert!(err.detail.is_some());
    }

    #[test]
    fn honors_caller_provided_status_code_message_overrides() {
        let err = match parse_registry_input(
            name_validator,
            &json!(42),
            ParseRegistryInputOpts {
                status: Some(http::StatusCode::UNPROCESSABLE_ENTITY),
                code: Some(RegistryErrorCode::NameInvalid),
                message: Some("bad name".to_owned()),
            },
        ) {
            Err(e) => e,
            Ok(_) => panic!("invalid input accepted"),
        };
        assert_eq!(err.status.as_u16(), 422);
        assert_eq!(err.code, RegistryErrorCode::NameInvalid);
        assert_eq!(err.to_string(), "bad name");
    }
}
