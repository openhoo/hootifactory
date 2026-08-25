//! Validation plumbing shared by the wire newtypes.
//!
//! `FieldIssue`/`ContractError` mirror the zod issue shape (`path` + `message`)
//! so request handlers can surface the same structured validation issues as
//! the TypeScript API.

use std::fmt;

/// One validation failure: where it happened and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldIssue {
    /// Dotted path to the offending field (empty for top-level scalars).
    pub path: String,
    /// Human-readable message; mirrors embedded TS messages verbatim where
    /// the zod chain carried one.
    pub message: String,
}

impl fmt::Display for FieldIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// Aggregated contract validation error (all issues at once).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractError {
    pub issues: Vec<FieldIssue>,
}

impl ContractError {
    /// Single-issue convenience constructor.
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self { issues: vec![FieldIssue { path: path.into(), message: message.into() }] }
    }

    /// Appends another issue.
    pub fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.issues.push(FieldIssue { path: path.into(), message: message.into() });
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid contract payload")?;
        for issue in &self.issues {
            write!(f, "; {issue}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ContractError {}

/// String length as counted by JavaScript `.length` (UTF-16 code units).
///
/// zod's `.min()`/`.max()` count UTF-16 units; Rust `chars().count()` would
/// undercount astral characters and drift from the TS boundary matrices.
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn displays_issues_with_paths() {
        let err = ContractError::new("slug", "too short");
        assert_eq!(err.to_string(), "invalid contract payload; slug: too short");
        assert_eq!(err.issues.len(), 1);
    }

    #[test]
    fn counts_utf16_units_like_javascript() {
        assert_eq!(utf16_len("abc"), 3);
        // U+1F600 is one char in Rust but two UTF-16 code units in JS.
        assert_eq!(utf16_len("\u{1F600}"), 2);
    }
}
