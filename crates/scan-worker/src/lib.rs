//! `scan-worker` — outbox claim loop, scanning pipeline, policy gates, sweeps.
//!
//! Rust port of `apps/scan-worker/src` (ARCHITECTURE-RUST.md §2/§5). The
//! binary entry point is `hooti-scan-worker` (`src/main.rs`). The crate owns
//! its durable scan-outbox loop instead of reusing the pg-boss queue for the
//! reason documented on [`worker_loop`]: scanning gates the publish path and
//! must stay transactionally coupled to artifact writes.
#![forbid(unsafe_code)]

pub mod health;
pub mod manifest_graph;
pub mod pipeline;
pub mod scan_bytes;
mod scan_dependencies;
mod scan_gating;
mod scan_outbox_rows;
pub mod scan_policy;
mod scan_results;
pub mod scan_runtime;
pub mod worker_loop;
pub mod worker_loop_sql;

pub use scan_runtime::scanner_runtime_from_env;
pub use worker_loop::{claim_scan_intents, reclaim_stuck_scans};

/// Shared error type for worker-side failures (message-carrying like the TS
/// `Error` throws; surfaced through logs + outbox `last_error`).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct WorkerError(pub String);
