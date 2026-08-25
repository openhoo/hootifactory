//! Deterministic text/HTML email templates.
//!
//! Hand-written port of `renderEmail` in `packages/email/src/index.ts` —
//! subjects, body lines, join separators and escaping order are copied
//! verbatim so rendered output is byte-for-byte identical to the TS renderer
//! for the same inputs. Manual escaping (a direct port of TS `escapeHtml`) is
//! used instead of askama to keep the template strings literal and testable as
//! golden output.

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};

use crate::model::EmailJob;

/// A fully rendered email ready for SMTP delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Port of the TS `escapeHtml`: `& < > " '` in that fixed order.
#[must_use]
pub fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Normalize the enqueued expiry timestamp the way the TS `expiryText` helper
/// does: valid dates become ISO-8601 UTC with millisecond precision (JS
/// `Date#toISOString`), unparseable input degrades to `"soon"`. Date-only
/// strings are interpreted as UTC midnight like JS `new Date("YYYY-MM-DD")`.
#[must_use]
pub fn expiry_text(expires_at: &str) -> String {
    if let Ok(date) = DateTime::parse_from_rfc3339(expires_at) {
        return date.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Millis, true);
    }
    if let Ok(date) = NaiveDate::parse_from_str(expires_at, "%Y-%m-%d")
        && let Some(midnight) = date.and_hms_opt(0, 0, 0)
    {
        return midnight.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true);
    }
    "soon".to_owned()
}

/// Render a job into subject/text/html exactly like the TS renderer.
#[must_use]
pub fn render_email(job: &EmailJob) -> RenderedEmail {
    match job {
        EmailJob::PasswordReset { to, expires_at, reset_url, .. } => {
            let expires = expiry_text(expires_at);
            RenderedEmail {
                to: to.clone(),
                subject: "Reset your Hootifactory password".to_owned(),
                text: [
                    "A password reset was requested for your Hootifactory account.".to_owned(),
                    String::new(),
                    format!("Reset password: {reset_url}"),
                    String::new(),
                    format!("This link expires at {expires}."),
                    "If you did not request this, you can ignore this email.".to_owned(),
                ]
                .join("\n"),
                html: [
                    "<p>A password reset was requested for your Hootifactory account.</p>"
                        .to_owned(),
                    format!("<p><a href=\"{}\">Reset password</a></p>", escape_html(reset_url)),
                    format!("<p>This link expires at {}.</p>", escape_html(&expires)),
                    "<p>If you did not request this, you can ignore this email.</p>".to_owned(),
                ]
                .join(""),
            }
        }
        EmailJob::OidcLink { to, expires_at, link_url, provider_name, .. } => {
            let expires = expiry_text(expires_at);
            RenderedEmail {
                to: to.clone(),
                subject: "Confirm your Hootifactory sign-in".to_owned(),
                text: [
                    format!(
                        "A {provider_name} sign-in wants to link to this Hootifactory account."
                    ),
                    String::new(),
                    format!("Confirm sign-in: {link_url}"),
                    String::new(),
                    format!("This link expires at {expires}."),
                    "If you did not try to sign in, you can ignore this email.".to_owned(),
                ]
                .join("\n"),
                html: [
                    format!(
                        "<p>A {} sign-in wants to link to this Hootifactory account.</p>",
                        escape_html(provider_name)
                    ),
                    format!("<p><a href=\"{}\">Confirm sign-in</a></p>", escape_html(link_url)),
                    format!("<p>This link expires at {}.</p>", escape_html(&expires)),
                    "<p>If you did not try to sign in, you can ignore this email.</p>".to_owned(),
                ]
                .join(""),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EmailJob;

    fn password_reset(reset_url: &str) -> EmailJob {
        EmailJob::PasswordReset {
            to: "alice@example.test".to_owned(),
            expires_at: "2026-06-01T12:00:00.000Z".to_owned(),
            delivery_key: "password-reset-1".to_owned(),
            reset_url: reset_url.to_owned(),
        }
    }

    #[test]
    fn renders_password_reset_with_golden_text_and_html() {
        let rendered =
            render_email(&password_reset("https://hoot.example.test/reset-password?token=abc"));
        assert_eq!(rendered.to, "alice@example.test");
        assert_eq!(rendered.subject, "Reset your Hootifactory password");
        assert_eq!(
            rendered.text,
            "A password reset was requested for your Hootifactory account.\n\n\
             Reset password: https://hoot.example.test/reset-password?token=abc\n\n\
             This link expires at 2026-06-01T12:00:00.000Z.\n\
             If you did not request this, you can ignore this email."
        );
        assert_eq!(
            rendered.html,
            "<p>A password reset was requested for your Hootifactory account.</p>\
             <p><a href=\"https://hoot.example.test/reset-password?token=abc\">Reset password</a></p>\
             <p>This link expires at 2026-06-01T12:00:00.000Z.</p>\
             <p>If you did not request this, you can ignore this email.</p>"
        );
    }

    fn oidc_link(provider_name: &str) -> EmailJob {
        EmailJob::OidcLink {
            to: "alice@example.test".to_owned(),
            expires_at: "2026-06-01T12:00:00.000Z".to_owned(),
            delivery_key: "oidc-link-1".to_owned(),
            link_url:
                "https://hoot.example.test/api/auth/oidc/link/confirm?token=abc\" onclick=\"x"
                    .to_owned(),
            provider_name: provider_name.to_owned(),
        }
    }

    #[test]
    fn renders_oidc_link_with_golden_text_and_html() {
        let rendered = render_email(&oidc_link("Example IdP"));
        assert_eq!(rendered.subject, "Confirm your Hootifactory sign-in");
        assert_eq!(
            rendered.text,
            "A Example IdP sign-in wants to link to this Hootifactory account.\n\n\
             Confirm sign-in: https://hoot.example.test/api/auth/oidc/link/confirm?token=abc\" onclick=\"x\n\n\
             This link expires at 2026-06-01T12:00:00.000Z.\n\
             If you did not try to sign in, you can ignore this email."
        );
        assert_eq!(
            rendered.html,
            "<p>A Example IdP sign-in wants to link to this Hootifactory account.</p>\
             <p><a href=\"https://hoot.example.test/api/auth/oidc/link/confirm?token=abc&quot; onclick=&quot;x\">Confirm sign-in</a></p>\
             <p>This link expires at 2026-06-01T12:00:00.000Z.</p>\
             <p>If you did not try to sign in, you can ignore this email.</p>"
        );
    }

    #[test]
    fn escapes_provider_names_in_html_but_not_text() {
        // TS parity: `expect(rendered.text).toContain("<script>")`,
        // `expect(rendered.html).toContain("&lt;script&gt;")`.
        let rendered = render_email(&oidc_link("<script>"));
        assert!(rendered.text.contains("<script>"), "{}", rendered.text);
        assert!(rendered.html.contains("&lt;script&gt;"), "{}", rendered.html);
        assert!(!rendered.html.contains("<script>"), "{}", rendered.html);
    }

    #[test]
    fn escapes_all_five_entities_in_order() {
        assert_eq!(escape_html("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d&quot;e&#39;f");
        // Escaping must not double-process its own replacement output.
        assert_eq!(escape_html("&&"), "&amp;&amp;");
    }

    #[test]
    fn normalizes_valid_expiry_timestamps_to_iso_utc_millis() {
        assert_eq!(expiry_text("2026-06-01T12:00:00.000Z"), "2026-06-01T12:00:00.000Z");
        // Offset timestamps normalize to UTC like Date#toISOString.
        assert_eq!(expiry_text("2026-06-01T14:30:00+02:00"), "2026-06-01T12:30:00.000Z");
        // Date-only input means UTC midnight, like JS new Date("YYYY-MM-DD").
        assert_eq!(expiry_text("2026-06-01"), "2026-06-01T00:00:00.000Z");
    }

    #[test]
    fn falls_back_to_soon_for_unparseable_expiry() {
        assert_eq!(expiry_text("not-a-date"), "soon");
        assert_eq!(expiry_text(""), "soon");
    }
}
