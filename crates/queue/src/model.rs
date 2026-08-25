//! Queue data model and well-known queue names.

use serde_json::Value;
use uuid::Uuid;

/// The only durable queue consumer today (contract §4.6).
pub const EMAIL_SEND: &str = "email.send";

/// Row states (contract §4.6: created|active|completed|failed).
pub const JOB_STATE_CREATED: &str = "created";
pub const JOB_STATE_ACTIVE: &str = "active";
pub const JOB_STATE_COMPLETED: &str = "completed";
pub const JOB_STATE_FAILED: &str = "failed";

/// A claimed job handed to a worker handler.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    pub id: Uuid,
    pub name: String,
    /// Untrusted JSON from the database: consumers re-validate at the dequeue
    /// boundary (TS parity: pg-boss job data is plain JSON read back).
    pub payload: Value,
}
