//! OIDC claim extraction: walk a dotted claim path into an ID-token /
//! UserInfo payload and coerce the result into the shapes callers need.
//! Port of `packages/auth/src/oidc-claim-path.ts`.

use serde_json::Value;

fn claim_value<'a>(payload: &'a Value, claim_path: &str) -> Option<&'a Value> {
    let mut current = payload;
    for part in claim_path.split('.') {
        let record = current.as_object()?;
        if part.is_empty() {
            return None;
        }
        current = record.get(part)?;
    }
    Some(current)
}

/// Extract group claims from an OIDC ID-token payload using the configured
/// claim path. String claims become single-element lists; non-string array
/// entries are dropped (`extractGroups`).
pub fn extract_groups(payload: &Value, group_claim: &str) -> Vec<String> {
    let raw = claim_value(payload, group_claim);
    match raw {
        Some(Value::Array(items)) => {
            items.iter().filter_map(|item| item.as_str().map(str::to_owned)).collect()
        }
        Some(Value::String(single)) => vec![single.clone()],
        _ => Vec::new(),
    }
}

/// Extract a trimmed string claim by dotted path; `null` for missing, empty,
/// or non-string values (`extractStringClaim`).
pub fn extract_string_claim(payload: &Value, claim_path: &str) -> Option<String> {
    match claim_value(payload, claim_path) {
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_groups_handles_array_string_and_missing_claims() {
        // Port of packages/auth/src/oidc.test.ts (extractGroups block).
        assert_eq!(extract_groups(&json!({"groups": ["a", "b"]}), "groups"), vec!["a", "b"]);
        assert_eq!(extract_groups(&json!({"roles": "admin"}), "roles"), vec!["admin"]);
        assert_eq!(
            extract_groups(&json!({"realm": {"roles": ["admin"]}}), "realm.roles"),
            vec!["admin"]
        );
        assert!(extract_groups(&json!({}), "groups").is_empty());
        // Non-string array entries are dropped.
        assert_eq!(extract_groups(&json!({"groups": ["a", 1, true]}), "groups"), vec!["a"]);
    }

    #[test]
    fn extract_string_claim_trims_nested_strings_and_rejects_non_strings() {
        assert_eq!(
            extract_string_claim(
                &json!({"profile": {"email": " Alice@example.TEST "}}),
                "profile.email"
            ),
            Some("Alice@example.TEST".to_owned())
        );
        assert_eq!(extract_string_claim(&json!({"profile": {"email": ""}}), "profile.email"), None);
        assert_eq!(
            extract_string_claim(&json!({"profile": {"email": 123}}), "profile.email"),
            None
        );
    }
}
