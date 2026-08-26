//! Ordered middleware stack. Request order (mirrors `apps/api/src/app.ts`):
//! security headers → request telemetry → body limits → authenticate →
//! cross-origin session-write rejection → registry write admission.
//!
//! In axum the LAST `.layer()` call is outermost (runs first), so
//! [`super::bootstrap_router`] applies these in reverse.

pub mod admission;
pub mod authenticate;
pub mod body_limit;
pub mod csrf;
pub mod security_headers;
