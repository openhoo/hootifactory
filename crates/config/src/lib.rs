//! Validated runtime environment for Hootifactory — Rust port of
//! `packages/config` (`schema.ts` + `validators.ts`).
//!
//! Construct ONCE at startup via [`Env::from_env()`] (or
//! [`Env::load_from`] with an explicit source in tests) and thread it
//! through application state. There is deliberately no global singleton.

mod env;
mod error;
pub(crate) mod mappings;
mod url;
pub(crate) mod validators;

pub use env::{
    ApiConfig, AuthConfig, DatabaseConfig, EmailConfig, Env, NodeEnv, OidcConfig, OidcGroupMapping,
    OidcGroupMappings, OtelConfig, PluginAllowlists, QueueConfig, S3Config, ScannerConfig,
    WebConfig, WorkersConfig,
};
pub use error::{ConfigError, FieldIssue};

// Vocabulary re-exported from `types` so consumers only need `config`.
pub use types::{LogLevel, ScannerCliRuntime};
