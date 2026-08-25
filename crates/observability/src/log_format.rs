//! Log metadata sanitization — port of `packages/observability/src/log-format.ts`.
//!
//! Sensitive keys keep their key but have the ENTIRE value masked; word
//! splitting follows camelCase/snake_case/kebab-case boundaries, and `token`
//! only matches as the FINAL singular word so metrics like `tokenCount` and
//! `totalTokens` survive.

use serde_json::{Map, Number, Value};

use crate::constants::{
    MAX_JSON_DEPTH, MAX_META_ATTRIBUTE_LENGTH, MAX_META_ATTRIBUTES, REDACTED, TRUNCATED,
};

const SENSITIVE_LOG_KEY_TERMS: [&str; 5] =
    ["authorization", "cookie", "password", "secret", "credential"];

/// Port of TS `KEY_WORDS_PATTERN = /[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+/g`
/// implemented as a hand-rolled tokenizer because the pinned `regex` crate has
/// no look-ahead support. Non-ASCII characters act as separators, exactly like
/// unmatched characters in the JS regex.
pub fn key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let n = chars.len();
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < n {
        let c = chars[i];
        if c.is_ascii_uppercase() {
            // Maximal uppercase run `[A-Z]+` starting at `i`.
            let mut end = i + 1;
            while end < n && chars[end].is_ascii_uppercase() {
                end += 1;
            }
            // Alt 1: `[A-Z]+(?=[A-Z][a-z])` — an all-caps prefix splits right
            // before a trailing Upper|lower pair: "ABCDef" -> ["abc", "def"].
            // (Within a pure uppercase run only the final pair can satisfy the
            // lookahead, so no backtracking search is needed.)
            if i + 1 < end && end < n && chars[end].is_ascii_lowercase() {
                words.push(chars[i..end - 1].iter().collect::<String>().to_lowercase());
                i = end - 1;
                continue;
            }
            // Alt 2: `[A-Z]?[a-z]+` — one leading uppercase merges with the
            // following lowercase run: "Set-Cookie" -> ["set", "cookie"],
            // "accessToken" -> ["access", "token"].
            if i + 1 < n && chars[i + 1].is_ascii_lowercase() {
                let mut j = i + 1;
                while j < n && chars[j].is_ascii_lowercase() {
                    j += 1;
                }
                words.push(chars[i..j].iter().collect::<String>().to_lowercase());
                i = j;
                continue;
            }
            // Alt 3: bare `[A-Z]+`.
            words.push(chars[i..end].iter().collect::<String>().to_lowercase());
            i = end;
        } else if c.is_ascii_lowercase() {
            let start = i;
            while i < n && chars[i].is_ascii_lowercase() {
                i += 1;
            }
            words.push(chars[start..i].iter().collect::<String>().to_lowercase());
        } else if c.is_ascii_digit() {
            let start = i;
            while i < n && chars[i].is_ascii_digit() {
                i += 1;
            }
            words.push(chars[start..i].iter().collect());
        } else {
            // Separator: any character the JS regex would skip.
            i += 1;
        }
    }
    words
}

/// Whether a meta key must have its value masked (`isSensitiveLogKey`).
///
/// - The sensitive terms match as a whole word anywhere, singular or plural
///   (a single trailing "s" tolerated): "password", "clientSecret", "Set-Cookie".
/// - "token" matches only as the final word and only in the singular.
pub fn is_sensitive_log_key(key: &str) -> bool {
    let words = key_words(key);
    for (index, word) in words.iter().enumerate() {
        let singular = word.strip_suffix('s').unwrap_or(word);
        if SENSITIVE_LOG_KEY_TERMS.contains(&word.as_str())
            || SENSITIVE_LOG_KEY_TERMS.contains(&singular)
        {
            return true;
        }
        if word == "token" && index == words.len() - 1 {
            return true;
        }
    }
    false
}

/// Sanitize arbitrary JSON metadata for console output (`sanitizeForJson`).
///
/// The input is a fully materialized `serde_json::Value`, so cycles and
/// throwing getters cannot occur (the TS `[Circular]` / `[Thrown: …]` markers
/// are therefore unreachable here); the depth cap still applies. Sensitive
/// keys mask their whole value regardless of type.
pub fn sanitize_for_json(value: &Value) -> Value {
    sanitize_inner(value, 0)
}

fn sanitize_inner(value: &Value, depth: usize) -> Value {
    if depth >= MAX_JSON_DEPTH {
        return Value::String(TRUNCATED.to_string());
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(_) => value.clone(),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| sanitize_inner(item, depth + 1)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (key, child) in map {
                if is_sensitive_log_key(key) {
                    // Keep the key so the log line shows the field existed,
                    // but mask the entire value.
                    out.insert(key.clone(), Value::String(REDACTED.to_string()));
                    continue;
                }
                out.insert(key.clone(), sanitize_inner(child, depth + 1));
            }
            Value::Object(out)
        }
    }
}

/// Serialize a sanitized line to JSON. `serde_json` cannot fail on `Value`
/// input; this mirrors TS `safeJsonStringify` by returning an error-line
/// fallback should serialization ever become fallible.
pub fn safe_json_stringify(value: &Value) -> String {
    match serde_json::to_string(value) {
        Ok(s) => s,
        Err(err) => {
            let fallback = serde_json::json!({
                "t": crate::otel_helpers::timestamp_now_iso8601(),
                "level": "error",
                "msg": "failed to serialize log line",
                "meta": err.to_string(),
            });
            fallback.to_string()
        }
    }
}

/// A flattened scalar attribute extracted from meta (`attributesForMeta` /
/// `attributesForSanitizedMeta`). Kept OTel-free for unit testing; converted
/// to OpenTelemetry values by the layer/logger emit path.
#[derive(Debug, Clone, PartialEq)]
pub enum MetaAttr {
    Str(String),
    Num(f64),
    Int(i64),
    Bool(bool),
}

impl MetaAttr {
    pub fn from_json(value: &Value) -> Option<MetaAttr> {
        Some(match value {
            Value::Null => return None,
            Value::Bool(b) => MetaAttr::Bool(*b),
            Value::Number(n) => number_to_attr(n)?,
            Value::String(s) => MetaAttr::Str(s.clone()),
            other => MetaAttr::Str(truncate(&other.to_string(), MAX_META_ATTRIBUTE_LENGTH)),
        })
    }
}

fn number_to_attr(n: &Number) -> Option<MetaAttr> {
    if let Some(i) = n.as_i64() { Some(MetaAttr::Int(i)) } else { n.as_f64().map(MetaAttr::Num) }
}

pub fn truncate(value: &str, max: usize) -> String {
    if max == 0 || value.chars().count() <= max {
        return value.to_string();
    }
    let keep = max.saturating_sub(3);
    format!("{}...", value.chars().take(keep).collect::<String>())
}

/// Flatten sanitized meta into bounded attributes:
/// scalars become `meta.<key>`; structured values become truncated JSON
/// strings; at most [`MAX_META_ATTRIBUTES`] entries are kept.
/// `error_name`/`error_message`/`error_stack` mirror TS `exceptionAttributes`.
pub fn attributes_for_sanitized_meta(
    meta: Option<&Value>,
    error: Option<&Value>,
) -> Vec<(String, MetaAttr)> {
    let mut attrs: Vec<(String, MetaAttr)> = Vec::new();
    if let Some(error) = error {
        append_exception_attrs(&mut attrs, error);
    }
    let Some(meta) = meta else { return attrs };
    let Value::Object(map) = meta else {
        let rendered = match meta {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        attrs.push(("meta.value".to_string(), MetaAttr::Str(rendered)));
        return attrs;
    };
    for (key, value) in map.iter().take(MAX_META_ATTRIBUTES) {
        match MetaAttr::from_json(value) {
            Some(attr) => attrs.push((format!("meta.{key}"), attr)),
            None => continue,
        }
    }
    attrs
}

/// Extract `{ name, message }` from an error-shaped value (TS `errorForMeta`
/// reading `meta.error`) plus optional `stack`.
pub fn error_for_meta(meta: &Value) -> Option<Value> {
    let Value::Object(map) = meta else { return None };
    let nested = map.get("error")?;
    if nested.is_null() {
        return None;
    }
    if let Value::Object(obj) = nested {
        let name = obj.get("name").and_then(Value::as_str);
        let message = obj.get("message").and_then(Value::as_str);
        if name.is_some() || message.is_some() {
            return Some(nested.clone());
        }
        return None;
    }
    None
}

fn append_exception_attrs(attrs: &mut Vec<(String, MetaAttr)>, error: &Value) {
    let obj = match error {
        Value::Object(obj) => obj,
        _ => return,
    };
    if let Some(name) = obj.get("name").and_then(Value::as_str) {
        attrs.push(("exception.type".to_string(), MetaAttr::Str(name.to_string())));
    }
    if let Some(message) = obj.get("message").and_then(Value::as_str) {
        attrs.push(("exception.message".to_string(), MetaAttr::Str(message.to_string())));
    }
    if let Some(stack) = obj.get("stack").and_then(Value::as_str) {
        attrs.push(("exception.stacktrace".to_string(), MetaAttr::Str(stack.to_string())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_sensitive_keys_in_nested_objects_and_arrays() {
        assert_eq!(
            sanitize_for_json(&json!({
                "request": {
                    "headers": {
                        "Authorization": "Bearer abc",
                        "set-cookie": "sid=1",
                        "accept": "text/html"
                    }
                },
                "attempts": [
                    {"password": "hunter2", "user": "owl"},
                    {"refresh_token": "r-1"}
                ],
                "credentials": {"accessKeyId": "AKIA", "secretAccessKey": "shhh"}
            })),
            json!({
                "request": {
                    "headers": {
                        "Authorization": "[redacted]",
                        "set-cookie": "[redacted]",
                        "accept": "text/html"
                    }
                },
                "attempts": [
                    {"password": "[redacted]", "user": "owl"},
                    {"refresh_token": "[redacted]"}
                ],
                "credentials": "[redacted]"
            })
        );
    }

    #[test]
    fn redacts_non_string_sensitive_values_wholesale() {
        assert_eq!(
            sanitize_for_json(&json!({
                "apiToken": 12345,
                "clientSecret": {"id": "c1", "value": "v"},
                "passwordHistory": ["a", "b"]
            })),
            json!({
                "apiToken": "[redacted]",
                "clientSecret": "[redacted]",
                "passwordHistory": "[redacted]"
            })
        );
    }

    #[test]
    fn keeps_innocuous_keys_containing_sensitive_substrings() {
        let meta = json!({
            "tokenCount": 42,
            "totalTokens": 1337,
            "inputTokens": 10,
            "tokenizer": "bpe",
            "secretive": "adjective",
            "cookbook": "recipes"
        });
        assert_eq!(sanitize_for_json(&meta), meta);
    }

    #[test]
    fn is_sensitive_log_key_applies_word_boundary_matching() {
        for key in [
            "authorization",
            "Authorization",
            "set-cookie",
            "cookies",
            "PASSWORD",
            "db_password",
            "clientSecret",
            "secret_key",
            "credential",
            "credentials",
            "token",
            "accessToken",
            "refresh_token",
            "x-auth-token",
        ] {
            assert!(is_sensitive_log_key(key), "{key} should be sensitive");
        }
        for key in [
            "tokenCount",
            "totalTokens",
            "tokenizer",
            "secretive",
            "cookbook",
            "passwordless",
            "user",
        ] {
            assert!(!is_sensitive_log_key(key), "{key} should be kept");
        }
    }

    #[test]
    fn caps_depth_with_truncation_marker() {
        let deep = {
            let mut v = json!(42);
            for _ in 0..10 {
                v = json!({"nested": v});
            }
            v
        };
        let sanitized = sanitize_for_json(&deep);
        // depth 0..5 descend, depth 6 truncates.
        let mut cursor = &sanitized;
        for _ in 0..6 {
            cursor = &cursor["nested"];
        }
        assert_eq!(cursor, &json!("[Truncated]"));
    }

    #[test]
    fn flattens_meta_into_bounded_attributes_with_redaction() {
        let sanitized = sanitize_for_json(&json!({
            "moduleId": "npm",
            "durationMs": 12.5,
            "ok": true,
            "nested": {"value": "kept"}
        }));
        let attrs = attributes_for_sanitized_meta(Some(&sanitized), None);
        assert!(attrs.contains(&("meta.moduleId".into(), MetaAttr::Str("npm".into()))));
        assert!(attrs.contains(&("meta.durationMs".into(), MetaAttr::Num(12.5))));
        assert!(attrs.contains(&("meta.ok".into(), MetaAttr::Bool(true))));
        assert!(
            attrs.contains(&("meta.nested".into(), MetaAttr::Str(r#"{"value":"kept"}"#.into())))
        );
    }

    #[test]
    fn exception_attributes_flow_from_error_object() {
        let attrs = attributes_for_sanitized_meta(
            None,
            Some(&json!({
                "name": "Error", "message": "broken"
            })),
        );
        assert_eq!(
            attrs,
            vec![
                ("exception.type".to_string(), MetaAttr::Str("Error".into())),
                ("exception.message".to_string(), MetaAttr::Str("broken".into()))
            ]
        );
    }

    #[test]
    fn truncate_appends_ellipsis() {
        assert_eq!(truncate("abcdefg", 7), "abcdefg");
        assert_eq!(truncate("abcdefgh", 7), "abcd...");
        assert_eq!(truncate("", 4), "");
    }

    #[test]
    fn key_words_matches_js_tokenizer() {
        assert_eq!(key_words("accessToken"), ["access", "token"]);
        assert_eq!(key_words("ABCDef"), ["abc", "def"]);
        assert_eq!(key_words("x-auth-token"), ["x", "auth", "token"]);
        assert_eq!(key_words("db_password"), ["db", "password"]);
        assert_eq!(key_words("set-cookie"), ["set", "cookie"]);
        assert_eq!(key_words("v2Token"), ["v", "2", "token"]);
    }

    #[test]
    fn extracts_error_from_error_shaped_meta() {
        let meta = json!({"queue": "email.send", "error": {"name": "Error", "message": "boom"}});
        let err = error_for_meta(&meta).map(|e| e["message"].clone());
        assert_eq!(err, Some(json!("boom")));
        assert!(error_for_meta(&json!({"error": null})).is_none());
        assert!(error_for_meta(&json!({"error": "plain"})).is_none());
    }
}
