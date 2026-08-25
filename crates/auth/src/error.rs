//! Crate error type. TS sources throw plain `Error`s with descriptive
//! messages; the port keeps those messages verbatim inside
//! [`AuthError::Internal`] so callers (api layer) can map them to HTTP
//! responses exactly as before.

/// Errors surfaced by auth operations.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Domain failure carrying the TS error message verbatim.
    #[error("{0}")]
    Internal(String),
    /// Database failure.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

impl AuthError {
    /// Build an [`AuthError::Internal`] from any displayable value.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

/// Shorthand result type for the crate.
pub type AuthResult<T> = Result<T, AuthError>;
