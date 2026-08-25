//! Scanner error vocabulary (thiserror) — the Rust stand-in for the plain
//! `Error`s thrown by `packages/scanner/src` (`runtime.ts`, `registry.ts`,
//! plugin `configFromEnv` implementations). Messages are byte-parity with the
//! TS sources so logs and tests match.

use std::fmt;

/// Errors surfaced by the scanner SDK and its plugins.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The plugin's declared input kind does not select an implemented entry
    /// point (`scan_stream`/`scan_content`/`scan_dependencies` default).
    #[error("scanner does not support {0} input")]
    Unsupported(&'static str),

    /// Startup-time configuration failure (misconfigured env for a scanner).
    #[error("{0}")]
    Config(String),

    /// CLI/Docker/REST runtime failure.
    #[error("{0}")]
    Runtime(String),

    /// A child scanner emitted more output than the configured ceiling; the
    /// scan fails instead of silently truncating attacker-controlled output.
    #[error("{command} produced more than {limit} bytes of output")]
    OutputTooLarge { command: String, limit: u64 },

    /// The child scanner did not finish within the configured timeout.
    #[error("{command} timed out after {timeout_ms}ms")]
    TimedOut { command: String, timeout_ms: u64 },

    /// The child scanner exited with a code outside the allowed set.
    #[error("{command} exited {exit_code}: {stderr}")]
    ExitStatus { command: String, exit_code: i32, stderr: String },

    /// Malformed JSON from a scanner's stdout or REST response.
    #[error(transparent)]
    Json(#[from] hooti_core::JsonParseError),
}

impl ScanError {
    /// Convenience constructor for [`ScanError::Runtime`] with formatting.
    pub fn runtime(message: impl fmt::Display) -> Self {
        Self::Runtime(message.to_string())
    }

    /// Convenience constructor for [`ScanError::Config`] with formatting.
    pub fn config(message: impl fmt::Display) -> Self {
        Self::Config(message.to_string())
    }
}
