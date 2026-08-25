//! Queue error taxonomy.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum QueueError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Enqueue delay out of representable range.
    #[error("invalid queue delay: {0}")]
    InvalidDelay(String),
}

pub type Result<T, E = QueueError> = std::result::Result<T, E>;
