//! Route group assembly (`apps/api/src/routes/*`).

pub mod api_v1;
pub mod audit;
pub mod auth_helpers;
pub mod auth_local;
pub mod auth_oidc;
pub mod auth_password_reset;
pub mod auth_schemas;
pub mod auth_throttle;
pub mod health;
pub mod validation;
