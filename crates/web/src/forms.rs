//! `application/x-www-form-urlencoded` parsing and form-validation helpers.
//! Handlers parse bodies into ordered pairs so repeated keys (grant rows,
//! multi-selects) survive; validation returns per-field messages that the
//! pages re-render with.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::Request;

/// Parse a urlencoded body into ordered `(key, value)` pairs.
#[must_use]
pub fn parse_pairs(raw: &[u8]) -> Vec<(String, String)> {
    let body = String::from_utf8_lossy(raw);
    raw_urlencoded_pairs(&body)
}

/// Parse an already-decoded-as-text query/body string.
#[must_use]
pub fn raw_urlencoded_pairs(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (
                urldecode(k),
                // '+' means space in urlencoded forms.
                urldecode(&v.replace('+', " ")),
            )
        })
        .collect()
}

/// Percent-decode a single component.
#[must_use]
pub fn urldecode(value: &str) -> String {
    percent_encoding::percent_decode_str(value).decode_utf8_lossy().into_owned()
}

/// First value for a key.
#[must_use]
pub fn first<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// All values for keys spelled `key[]` (PHP/Rails-style array encoding used by
/// the grant editor).
#[must_use]
pub fn array_values<'a>(pairs: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    let bracketed = format!("{key}[]");
    pairs.iter().filter(|(k, _)| k == &bracketed).map(|(_, v)| v.as_str()).collect()
}

/// Read the full request body then parse it as urlencoded pairs.
pub async fn read_form(request: Request<Body>) -> Result<Vec<(String, String)>, axum::Error> {
    let bytes = axum::body::to_bytes(request.into_body(), 1_048_576).await?;
    Ok(parse_pairs(&bytes))
}

/// Per-field error map rendered next to inputs.
pub type FieldErrors = HashMap<&'static str, String>;

/// The repository-name rule mirrored from the TS wizard
/// (`isValidRepositoryName` + wizard client checks).
#[must_use]
pub fn validate_repository_name(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Some("Name is required.".to_owned());
    }
    if trimmed.len() > 256 {
        return Some("Name must be 256 characters or fewer.".to_owned());
    }
    if trimmed.contains("..") {
        return Some("Name cannot contain \u{201c}..\u{201d}.".to_owned());
    }
    let valid = trimmed.starts_with(|c: char| c.is_ascii_alphanumeric())
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Some(
            "Use letters, numbers, dots, dashes, or underscores; must start with a letter or \
             number."
                .to_owned(),
        );
    }
    None
}

/// Description length rule from the TS wizard.
#[must_use]
pub fn validate_description(description: &str) -> Option<String> {
    if description.chars().count() > 2048 {
        return Some("Description must be 2048 characters or fewer.".to_owned());
    }
    None
}

/// Trimmed non-empty requirement shared by token/group/user names.
pub fn require_trimmed(value: &str, label: &'static str, max: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(format!("{label} is required."))
    } else if trimmed.len() > max {
        Err(format!("{label} must be {max} characters or fewer."))
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Optional positive integer (`expires_in_days`, retention `keep_last_n`…).
pub fn optional_positive_int(value: &str) -> Result<Option<i64>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<i64>() {
        Ok(v) if v > 0 => Ok(Some(v)),
        _ => Err("Enter a positive whole number.".to_owned()),
    }
}

/// Slug rule for orgs/groups (`^[a-z0-9][a-z0-9-]*$`, TS parity).
#[must_use]
pub fn validate_slug(slug: &str) -> Option<String> {
    let mut chars = slug.chars();
    let ok = match chars.next() {
        Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        }
        _ => false,
    };
    if ok { None } else { Some("Lowercase letters, numbers and dashes.".to_owned()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pairs_and_arrays() {
        let pairs = parse_pairs(b"a=1&b=x%20y&a=2&arr[]=one&arr[]=two%2Bthree");
        assert_eq!(first(&pairs, "b"), Some("x y"));
        assert_eq!(array_values(&pairs, "arr"), vec!["one", "two+three"]);
        let repeated: Vec<_> =
            pairs.iter().filter(|(k, _)| k == "a").map(|(_, v)| v.as_str()).collect();
        assert_eq!(repeated, vec!["1", "2"]);
    }

    #[test]
    fn repository_name_rules_match_wizard_copy() {
        assert_eq!(validate_repository_name("").as_deref(), Some("Name is required."));
        assert_eq!(
            validate_repository_name(&"x".repeat(257)).as_deref(),
            Some("Name must be 256 characters or fewer.")
        );
        assert_eq!(
            validate_repository_name("a..b").as_deref(),
            Some("Name cannot contain \u{201c}..\u{201d}.")
        );
        assert_eq!(
            validate_repository_name("_bad").as_deref(),
            Some(
                "Use letters, numbers, dots, dashes, or underscores; must start with a letter \
                 or number."
            )
        );
        assert_eq!(validate_repository_name("go-mod.core-1"), None);
    }

    #[test]
    fn description_limit() {
        assert_eq!(validate_description(""), None);
        assert!(validate_description(&"x".repeat(2049)).is_some());
        assert_eq!(validate_description(&"x".repeat(2048)), None);
    }

    #[test]
    fn optional_numbers() {
        assert_eq!(optional_positive_int(""), Ok(None));
        assert_eq!(optional_positive_int("30"), Ok(Some(30)));
        assert!(optional_positive_int("0").is_err());
        assert!(optional_positive_int("-3").is_err());
        assert!(optional_positive_int("soon").is_err());
    }

    #[test]
    fn slug_rule() {
        assert_eq!(validate_slug("acme"), None);
        assert_eq!(validate_slug("a-1"), None);
        assert!(validate_slug("-bad").is_some());
        assert!(validate_slug("Bad").is_some());
        assert!(validate_slug("").is_some());
    }
}
