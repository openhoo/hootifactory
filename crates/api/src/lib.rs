//! `api` — the axum HTTP service: bootstrap, ordered middleware stack, the
//! `/api/auth/*` + `/api/v1/*` route groups, and the registry catch-all
//! dispatch. Port of `apps/api/src` (ARCHITECTURE-RUST.md §2).
//!
//! Documented deviation from the TypeScript reference: `/openapi.json` is a
//! hand-maintained compiled-in JSON asset (see [`routes::api_v1::openapi`])
//! instead of being generated from zod schemas at request time — the wire
//! surface (paths, operation ids, summaries) is kept in sync by colocated
//! tests.

pub mod bootstrap;
pub mod compression;
pub mod error_response;
pub mod middleware;
pub mod platform_bridge;
pub mod registry_dispatch;
pub mod request_ip;
pub mod routes;
pub mod state;

#[cfg(test)]
pub(crate) mod test_support;

pub use state::AppState;
