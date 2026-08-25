//! Aggregated environment-validation error, mirroring
//! `loadEnv`'s `Invalid environment configuration:\n  - <path>: <message>` rendering.

use std::fmt;

/// One per-field validation issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldIssue {
    /// Environment variable name (or dotted sub-path for nested OIDC mappings).
    pub path: String,
    /// Human-readable message, matching the TS wording where contract-relevant.
    pub message: String,
}

/// Aggregated failure of [`crate::Env::load_from`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    issues: Vec<FieldIssue>,
}

impl ConfigError {
    pub(crate) fn new(issues: Vec<FieldIssue>) -> Self {
        Self { issues }
    }

    /// The collected per-field issues, in schema order.
    pub fn issues(&self) -> &[FieldIssue] {
        &self.issues
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Exact port of: `Invalid environment configuration:\n${issues}`
        // where each issue renders as `  - ${path.join(".") || "(root)"}: ${message}`.
        f.write_str("Invalid environment configuration:")?;
        for issue in &self.issues {
            let path = if issue.path.is_empty() { "(root)" } else { &issue.path };
            write!(f, "\n  - {path}: {}", issue.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_aggregated_message_like_load_env() {
        let err = ConfigError::new(vec![
            FieldIssue {
                path: "SCANNER_ENABLED".to_owned(),
                message: r#"expected a boolean, got "ture""#.to_owned(),
            },
            FieldIssue {
                path: "AUTH_OIDC_GROUP_MAPPINGS.devs.0.org".to_owned(),
                message: "org must be a slug (2-63 lowercase chars)".to_owned(),
            },
        ]);
        let expected = "Invalid environment configuration:\n\
                        \x20 - SCANNER_ENABLED: expected a boolean, got \"ture\"\n\
                        \x20 - AUTH_OIDC_GROUP_MAPPINGS.devs.0.org: org must be a slug (2-63 lowercase chars)";
        assert_eq!(err.to_string(), expected);
        assert_eq!(err.issues().len(), 2);
    }
}
