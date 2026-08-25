//! Email domain: queued-job model, deterministic renderer, pooled SMTP
//! delivery, and durable `email_deliveries` idempotency claims.
//!
//! Port of `packages/email/src/index.ts` + the mail-worker claim flow
//! (`apps/mail-worker/src/send-email-once.ts`). The environment enters through
//! [`config::EmailConfig`] (threaded `&Env` convention — no globals); the
//! database enters through [`db::Db`].
//!
//! - [`model`]: wire parsing of `email.send` payloads — unknown keys stripped
//!   like zod defaults; required fields validated at the boundary (issue #308).
//! - [`render`]: hand-written text/HTML templates, byte-for-byte intent with
//!   the TS renderer, deterministic HTML escaping.
//! - [`smtp`]: pooled lettre transport built from env, lazy [`Mailer`] with
//!   `EMAIL_ENABLED=false` no-op, `close_transport`.
//! - [`claim`]: insert-or-takeover idempotency claims against
//!   `email_deliveries` (`sent_at IS NULL` means in flight; stale unconfirmed
//!   claims become takeover-able after [`claim::CLAIM_TAKEOVER_AFTER_SECS`]).

mod claim;
mod model;
mod render;
mod smtp;

pub use claim::{
    CLAIM_SQL, CLAIM_TAKEOVER_AFTER_SECS, ClaimError, ClaimOutcome, EmailDeliveryPendingError,
    MARK_SENT_SQL, ROLLBACK_CLAIM_SQL, SENT_LOOKUP_SQL, claim_delivery, is_reclaimable, mark_sent,
    rollback_claim, stale_before,
};
pub use model::{
    EmailJob, InvalidEmailJobError, TEMPLATE_OIDC_LINK, TEMPLATE_PASSWORD_RESET, parse_email_job,
};
pub use render::{RenderedEmail, escape_html, expiry_text, render_email};
pub use smtp::{
    MAX_CONNECTIONS, MAX_MESSAGES_PER_CONNECTION, Mailer, PooledTransport, SmtpError,
    SmtpTransportConfig, SmtpTransportOptions, TransportConfigError, build_transport_options,
    close_transport, connect_transport, deliver_email, send_email,
};

/// Re-exported so consumers (mail-worker) depend on the same sqlx without
/// version drift concerns.
pub use db;
