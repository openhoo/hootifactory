//! Pooled SMTP delivery built on lettre.
//!
//! Port of the nodemailer wiring in `packages/email/src/index.ts`:
//! - half-configured credentials are rejected up front (a deployment that
//!   would SMTP-AUTH with an empty username/password fails every send);
//! - the pooled transport mirrors nodemailer's `maxConnections: 5`
//!   (`MAX_CONNECTIONS`) and documents `maxMessages: 100`
//!   ([`MAX_MESSAGES_PER_CONNECTION`]);
//! - `Message-ID` is deterministic: `<deliveryKey@hootifactory.local>`;
//! - a send fails when the server rejects any recipient — lettre surfaces
//!   per-recipient RCPT rejections as send errors, so end-to-end behavior
//!   matches the TS "partial rejection fails the send" rule;
//! - [`Mailer::send_email`] is a no-op returning `Ok(())` while
//!   `EMAIL_ENABLED=false`, and [`Mailer::close_transport`] closes the pooled
//!   transport.

use std::sync::Arc;

use config::EmailConfig;
use lettre::{
    AsyncSmtpTransport, Tokio1Executor,
    message::{Mailbox, Message, MultiPart},
    transport::{
        AsyncTransport,
        smtp::{PoolConfig, authentication::Credentials, client::Tls, client::TlsParameters},
    },
};
use tokio::sync::Mutex;

use crate::{model::EmailJob, render::render_email};

/// Pooled async SMTP transport type used across the crate.
pub type PooledTransport = AsyncSmtpTransport<Tokio1Executor>;

/// nodemailer `maxConnections: 5` parity.
pub const MAX_CONNECTIONS: u32 = 5;
/// nodemailer `maxMessages: 100` parity. Lettre recycles pooled connections
/// internally after each message and has no per-connection message cap; the
/// constant records the TS default for parity review.
pub const MAX_MESSAGES_PER_CONNECTION: usize = 100;

/// Mirror of the TS `SmtpTransportConfig` interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpTransportConfig {
    pub host: String,
    pub port: u16,
    pub secure: bool,
    pub require_tls: bool,
    pub user: Option<String>,
    pub password: Option<String>,
}

/// Pure result of [`build_transport_options`] (nodemailer options object
/// equivalent), kept free of lettre types so it can be asserted directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpTransportOptions {
    pub host: String,
    pub port: u16,
    pub secure: bool,
    pub require_tls: bool,
    /// `(user, password)` when both are configured.
    pub auth: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportConfigError {
    #[error("EMAIL_SMTP_HOST is required to send email")]
    MissingHost,
    #[error(
        "Incomplete SMTP credentials: set both EMAIL_SMTP_USER and EMAIL_SMTP_PASSWORD, or neither"
    )]
    IncompleteCredentials,
    #[error("invalid TLS configuration for host \"{host}\": {message}")]
    Tls { host: String, message: String },
}

/// Build the transport option set, rejecting half-configured credentials up
/// front. Exact TS parity including the error text.
pub fn build_transport_options(
    config: &SmtpTransportConfig,
) -> Result<SmtpTransportOptions, TransportConfigError> {
    if config.user.is_some() != config.password.is_some() {
        return Err(TransportConfigError::IncompleteCredentials);
    }
    Ok(SmtpTransportOptions {
        host: config.host.clone(),
        port: config.port,
        secure: config.secure,
        require_tls: config.require_tls,
        auth: config.user.clone().zip(config.password.clone()),
    })
}

fn transport_config(email: &EmailConfig) -> SmtpTransportConfig {
    SmtpTransportConfig {
        host: email.smtp_host.clone().unwrap_or_default(),
        port: email.smtp_port,
        secure: email.smtp_secure,
        require_tls: email.smtp_require_tls,
        user: email.smtp_user.clone(),
        password: email.smtp_password.clone(),
    }
}

fn tls_mode(host: &str, secure: bool, require_tls: bool) -> Result<Tls, TransportConfigError> {
    let parameters = || {
        TlsParameters::new(host.to_owned()).map_err(|err| TransportConfigError::Tls {
            host: host.to_owned(),
            message: err.to_string(),
        })
    };
    if secure {
        // Implicit TLS from the first byte (nodemailer `secure: true`, port 465).
        Ok(Tls::Wrapper(parameters()?))
    } else if require_tls {
        // STARTTLS mandatory; downgrade attacks fail the connection.
        Ok(Tls::Required(parameters()?))
    } else {
        // nodemailer's default behavior for `secure: false`: opportunistically
        // upgrade when the server advertises STARTTLS.
        Ok(Tls::Opportunistic(parameters()?))
    }
}

/// Build the pooled transport from env email config. The builder itself makes
/// no network connections; pooling kicks in lazily on first send.
pub fn connect_transport(email: &EmailConfig) -> Result<PooledTransport, TransportConfigError> {
    let options = build_transport_options(&transport_config(email))?;
    let host = options.host.trim();
    if host.is_empty() {
        return Err(TransportConfigError::MissingHost);
    }
    let mut builder =
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host.to_owned()).port(options.port);
    builder = builder.tls(tls_mode(host, options.secure, options.require_tls)?);
    if let Some((user, password)) = &options.auth {
        builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
    }
    Ok(builder.pool_config(PoolConfig::new().max_size(MAX_CONNECTIONS)).build())
}

#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    #[error(transparent)]
    Config(#[from] TransportConfigError),
    #[error("invalid email address: {0}")]
    Address(String),
    #[error("failed to build SMTP message: {0}")]
    Message(String),
    #[error("smtp send failed: {0}")]
    Send(#[from] lettre::transport::smtp::Error),
    #[error("smtp server did not accept the message")]
    NotAccepted,
}

/// Render and deliver a job over the given transport. The transport is a
/// parameter so this can be exercised without env machinery (TS parity);
/// [`Mailer::send_email`] supplies the pooled transport.
///
/// Fails if the SMTP server declines any recipient (even a partial rejection
/// fails the send): lettre errors the whole send per failing RCPT TO.
pub async fn deliver_email(
    job: &EmailJob,
    transport: &PooledTransport,
    from: &str,
) -> Result<(), SmtpError> {
    let rendered = render_email(job);
    let sender: Mailbox =
        from.parse().map_err(|err| SmtpError::Address(format!("EMAIL_FROM \"{from}\": {err}")))?;
    let recipient: Mailbox = rendered
        .to
        .parse()
        .map_err(|err| SmtpError::Address(format!("recipient \"{}\": {err}", rendered.to)))?;
    let message_id = format!("<{}@hootifactory.local>", job.delivery_key());
    let message = Message::builder()
        .from(sender)
        .to(recipient)
        .subject(rendered.subject)
        .message_id(Some(message_id.clone()))
        .multipart(MultiPart::alternative_plain_html(rendered.text, rendered.html))
        .map_err(|err| SmtpError::Message(err.to_string()))?;
    let response = transport.send(message).await?;
    // Defensive: lettre returns Err on any non-positive reply, so reaching a
    // response means every RCPT was accepted. Kept explicit to preserve the TS
    // "reject if any recipient rejected" contract against upstream changes.
    if !response.is_positive() {
        return Err(SmtpError::NotAccepted);
    }
    tracing::info!(template = job.template(), message_id = %message_id, "email sent");
    Ok(())
}

/// Env-backed handle mirroring the TS lazy singleton transporter: the pooled
/// transport is built on first send and closed explicitly via
/// [`Mailer::close_transport`].
#[derive(Debug)]
pub struct Mailer {
    email: EmailConfig,
    transport: Mutex<Option<Arc<PooledTransport>>>,
}

impl Mailer {
    #[must_use]
    pub fn new(email: EmailConfig) -> Self {
        Self { email, transport: Mutex::new(None) }
    }

    /// Whether sending is enabled (`EMAIL_ENABLED`).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.email.enabled
    }

    /// Render and deliver a job. No-op returning `Ok(())` while
    /// `EMAIL_ENABLED=false`.
    ///
    /// # Errors
    /// Transport construction or SMTP delivery failures.
    pub async fn send_email(&self, job: &EmailJob) -> Result<(), SmtpError> {
        if !self.email.enabled {
            tracing::debug!(
                template = job.template(),
                "email delivery skipped because EMAIL_ENABLED=false"
            );
            return Ok(());
        }
        let transport = self.transport().await?;
        deliver_email(job, &transport, &self.email.from).await
    }

    /// Close the pooled transport and drop it. A later send rebuilds lazily.
    pub async fn close_transport(&self) {
        if let Some(transport) = self.transport.lock().await.take() {
            transport.shutdown().await;
        }
    }

    async fn transport(&self) -> Result<Arc<PooledTransport>, SmtpError> {
        let mut guard = self.transport.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(connect_transport(&self.email)?);
        *guard = Some(Arc::clone(&built));
        Ok(built)
    }
}

/// Free-function alias over [`Mailer`] kept for API symmetry with the TS
/// module export; equivalent to [`Mailer::send_email`] on an enabled mailer.
pub async fn send_email(mailer: &Mailer, job: &EmailJob) -> Result<(), SmtpError> {
    mailer.send_email(job).await
}

/// Close the given mailer's pooled transport (TS `closeEmailTransport`).
pub async fn close_transport(mailer: &Mailer) {
    mailer.close_transport().await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn smtp_config(
        secure: bool,
        require_tls: bool,
        user: Option<&str>,
        password: Option<&str>,
    ) -> SmtpTransportConfig {
        SmtpTransportConfig {
            host: "smtp.example.test".to_owned(),
            port: 587,
            secure,
            require_tls,
            user: user.map(str::to_owned),
            password: password.map(str::to_owned),
        }
    }

    fn email_config(host: Option<&str>, user: Option<&str>) -> EmailConfig {
        EmailConfig {
            enabled: true,
            from: "Hootifactory <noreply@localhost>".to_owned(),
            smtp_host: host.map(str::to_owned),
            smtp_port: 587,
            smtp_secure: false,
            smtp_require_tls: true,
            smtp_user: user.map(str::to_owned),
            smtp_password: user.map(|_| "secret".to_owned()),
        }
    }

    #[test]
    fn builds_options_for_credentialed_non_secure_transport() {
        // Port of index.test.ts "requires STARTTLS for credentialed non-secure
        // SMTP transports".
        let options =
            build_transport_options(&smtp_config(false, true, Some("mailer"), Some("secret")))
                .unwrap();
        assert_eq!(options.host, "smtp.example.test");
        assert_eq!(options.port, 587);
        assert!(!options.secure);
        assert!(options.require_tls);
        assert_eq!(options.auth, Some(("mailer".to_string(), "secret".to_string())));
    }

    #[test]
    fn passes_transport_without_credentials() {
        let options = build_transport_options(&smtp_config(true, false, None, None)).unwrap();
        assert!(options.secure);
        assert!(!options.require_tls);
        assert_eq!(options.auth, None);
    }

    #[test]
    fn rejects_half_configured_credentials_in_both_directions() {
        let err =
            build_transport_options(&smtp_config(false, false, Some("mailer"), None)).unwrap_err();
        assert!(
            err.to_string()
                .contains("Incomplete SMTP credentials: set both EMAIL_SMTP_USER and EMAIL_SMTP_PASSWORD, or neither"),
            "{err}"
        );
        let err =
            build_transport_options(&smtp_config(false, false, None, Some("secret"))).unwrap_err();
        assert_eq!(err, TransportConfigError::IncompleteCredentials);
    }

    #[test]
    fn pool_parity_constants_match_nodemailer_defaults() {
        assert_eq!(MAX_CONNECTIONS, 5);
        assert_eq!(MAX_MESSAGES_PER_CONNECTION, 100);
    }

    #[test]
    fn connect_transport_requires_host_with_ts_error_text() {
        let err = connect_transport(&email_config(None, None)).unwrap_err();
        assert!(err.to_string().contains("EMAIL_SMTP_HOST is required to send email"), "{err}");
    }

    #[tokio::test]
    async fn connect_transport_builds_offline_for_valid_hosts() {
        // Builder + TLS parameter construction never touches the network; this
        // exercises the full option->lettre mapping for all three TLS modes.
        for (secure, require_tls, user) in
            [(true, false, None), (false, true, Some("mailer")), (false, false, None)]
        {
            let cfg = EmailConfig {
                smtp_secure: secure,
                smtp_require_tls: require_tls,
                ..email_config(Some("smtp.example.test"), user)
            };
            connect_transport(&cfg).unwrap();
        }
    }

    #[tokio::test]
    async fn disabled_mailer_is_a_no_op_without_touching_smtp() {
        let mut cfg = email_config(None, None);
        cfg.enabled = false;
        let mailer = Mailer::new(cfg);
        let job = crate::model::parse_email_job(&serde_json::json!({
            "template": "password_reset",
            "to": "alice@example.test",
            "resetUrl": "https://x.test/r",
            "expiresAt": "2026-06-01T12:00:00.000Z",
            "deliveryKey": "k1",
        }))
        .unwrap();
        // No host configured: would fail transport construction if not skipped.
        mailer.send_email(&job).await.unwrap();
        assert!(!mailer.is_enabled());
    }
}
