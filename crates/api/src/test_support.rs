//! Test fixtures shared across the api crate's unit tests: an empty plugin
//! registry and a validated `Env` built from an explicit source (no process
//! env access).

use config::Env;

/// An empty `RegistryPluginRegistry` for tests that need the registry seam but
/// no concrete plugins.
#[must_use]
pub fn empty_registry() -> registry::RegistryPluginRegistry {
    registry::RegistryPluginRegistry::new()
}

/// A deterministic non-production `Env` fixture. Overrides are applied on top
/// of the docker-compose defaults.
#[must_use]
pub fn test_env(overrides: &[(&str, &str)]) -> Env {
    let mut vars: Vec<(String, String)> = vec![
        ("NODE_ENV".to_owned(), "test".to_owned()),
        ("SESSION_SECRET".to_owned(), "test-session-secret-value-0123456789abcdef".to_owned()),
        ("DATABASE_URL".to_owned(), "postgres://test:test@localhost:5432/test".to_owned()),
    ];
    for (key, value) in overrides {
        vars.push(((*key).to_owned(), (*value).to_owned()));
    }
    // Validation is exercised by config's own tests; here a fixture that
    // cannot parse is a programming error in the test itself.
    Env::load_from(vars).unwrap_or_else(|e| panic!("test_env fixture failed validation: {e}"))
}
