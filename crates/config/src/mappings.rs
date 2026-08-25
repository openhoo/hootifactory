//! `AUTH_OIDC_GROUP_MAPPINGS`: strict nested JSON parse with issue paths.
//! Port of `oidcGroupMappings` + `OidcGroupMappingsSchema` in validators.ts.

use crate::env::OidcGroupMapping;
use crate::error::FieldIssue;

type IssueSink<'a> = &'a mut Vec<FieldIssue>;

/// `^[a-z0-9][a-z0-9-]{1,62}$`
fn org_slug_ok(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=63).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `^[a-z0-9][a-z0-9._-]{1,127}$`
fn group_slug_ok(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

#[test]
fn slug_rules_match_ts_regexes() {
    for ok in ["acme", "dev-team", "a1", "00"] {
        assert!(org_slug_ok(ok), "{ok}");
        assert!(group_slug_ok(ok), "{ok}");
    }
    assert!(group_slug_ok("team.lead_2"));
    for bad in ["-ab", "A-b", "a"] {
        assert!(!org_slug_ok(bad), "{bad}");
        assert!(!group_slug_ok(bad), "{bad}");
    }
}

fn issue(sink: IssueSink<'_>, path: String, message: impl Into<String>) {
    sink.push(FieldIssue { path, message: message.into() });
}

/// Parse a JSON object mapping group name → non-empty array of strict
/// `{ org, group }` entries. Blank input parses to an empty mapping; invalid
/// JSON produces exactly the TS message; nested schema failures are re-pathed
/// under `AUTH_OIDC_GROUP_MAPPINGS.<key>.<index>.<field>`.
pub(crate) fn parse_group_mappings(
    raw: &str,
    field: &str,
    sink: IssueSink<'_>,
) -> crate::env::OidcGroupMappings {
    let mut out = crate::env::OidcGroupMappings::new();
    let value: serde_json::Value = if raw.trim().is_empty() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(_) => {
                issue(sink, field.to_owned(), "must be valid JSON");
                return out;
            }
        }
    };

    let Some(map) = value.as_object() else {
        issue(sink, field.to_owned(), "expected object");
        return out;
    };

    for (group_name, entries) in map {
        if group_name.is_empty() {
            issue(sink, field.to_owned(), "string must contain at least 1 character(s)");
            continue;
        }
        let Some(list) = entries.as_array() else {
            issue(sink, format!("{field}.{group_name}"), "expected array");
            continue;
        };
        if list.is_empty() {
            issue(
                sink,
                format!("{field}.{group_name}"),
                "array must contain at least 1 element(s)",
            );
            continue;
        }
        let mut parsed_entries = Vec::with_capacity(list.len());
        for (i, entry) in list.iter().enumerate() {
            let base = format!("{field}.{group_name}.{i}");
            let Some(obj) = entry.as_object() else {
                issue(sink, base.clone(), "expected object");
                continue;
            };
            // strictObject: unknown keys rejected.
            for key in obj.keys() {
                if key != "org" && key != "group" {
                    issue(sink, format!("{base}.{key}"), "unrecognized key");
                }
            }
            let mut parse_field =
                |name: &str, ok: fn(&str) -> bool, message: &str| -> Option<String> {
                    let value = obj.get(name)?;
                    let s = value.as_str()?;
                    if ok(s) {
                        Some(s.to_owned())
                    } else {
                        issue(sink, format!("{base}.{name}"), message);
                        None
                    }
                };
            let org = parse_field("org", org_slug_ok, "org must be a slug (2-63 lowercase chars)");
            let group = parse_field("group", group_slug_ok, "group must be a slug (2-128 chars)");
            if let (Some(org), Some(group)) = (org, group) {
                parsed_entries.push(OidcGroupMapping { org, group });
            }
        }
        if !parsed_entries.is_empty() {
            out.insert(group_name.clone(), parsed_entries);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_parses_to_empty_mapping() {
        let mut sink = Vec::new();
        let parsed = parse_group_mappings("   ", "M", &mut sink);
        assert!(parsed.is_empty());
        assert!(sink.is_empty());
    }

    #[test]
    fn invalid_json_reports_exact_message() -> Result<(), Box<dyn std::error::Error>> {
        let mut sink = Vec::new();
        let _ = parse_group_mappings("{not valid json", "M", &mut sink);
        let i = sink.last().ok_or("expected issue")?;
        assert_eq!(i.path, "M");
        assert_eq!(i.message, "must be valid JSON");
        Ok(())
    }

    #[test]
    fn structural_failures_use_prefixed_paths() -> Result<(), Box<dyn std::error::Error>> {
        // Org slug too short.
        let mut sink = Vec::new();
        let json = r#"{"devs":[{"org":"a","group":"developers"}]}"#;
        let _ = parse_group_mappings(json, "M", &mut sink);
        let i = sink.last().ok_or("expected issue")?;
        assert_eq!(i.path, "M.devs.0.org");
        assert_eq!(i.message, "org must be a slug (2-63 lowercase chars)");

        // Invalid group slug.
        let mut sink = Vec::new();
        let json = r#"{"devs":[{"org":"acme","group":"-not-a-group"}]}"#;
        let _ = parse_group_mappings(json, "M", &mut sink);
        let i = sink.last().ok_or("expected issue")?;
        assert_eq!(i.path, "M.devs.0.group");

        // Empty array and unknown key.
        let mut sink = Vec::new();
        let json = r#"{"empty":[],"extra":[{"org":"acme","group":"devs","nope":1}]}"#;
        let _ = parse_group_mappings(json, "M", &mut sink);
        assert!(
            sink.iter().any(|i| i.path == "M.empty" && i.message.contains("at least 1")),
            "empty array flagged"
        );
        assert!(sink.iter().any(|i| i.path == "M.extra.0.nope"), "unknown key flagged");
        Ok(())
    }

    #[test]
    fn valid_mappings_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let mut sink = Vec::new();
        let json = r#"{"developers":[{"org":"acme","group":"developers"}],
            "admins":[{"org":"acme","group":"owners"},{"org":"tools","group":"admins"}]}"#;
        let parsed = parse_group_mappings(json, "M", &mut sink);
        assert!(sink.is_empty(), "no issues expected");
        assert_eq!(
            parsed["admins"][1],
            OidcGroupMapping { org: "tools".to_owned(), group: "admins".to_owned() }
        );
        assert_eq!(parsed["developers"].len(), 1);
        Ok(())
    }
}
