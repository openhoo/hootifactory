//! Wire model for queued `email.send` payloads.
//!
//! Port of the zod `discriminatedUnion("template", …)` in
//! `packages/email/src/index.ts` (`EmailJobSchema`). The discriminator is the
//! `"template"` tag with values [`TEMPLATE_PASSWORD_RESET`] /
//! [`TEMPLATE_OIDC_LINK`] (`EMAIL_TEMPLATE` in `@hootifactory/types`).
//!
//! Unknown keys (e.g. the telemetry context carrier stamped at enqueue) are
//! stripped, not rejected — zod's default object behavior in TS.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Template discriminator value: password reset.
pub const TEMPLATE_PASSWORD_RESET: &str = "password_reset";
/// Template discriminator value: OIDC sign-in link.
pub const TEMPLATE_OIDC_LINK: &str = "oidc_link";

/// A queued email. `delivery_key` is mandatory: it is the idempotency identity
/// of the send (queue singleton key, `email_deliveries` claim key, and the SMTP
/// Message-ID), so every enqueue site must derive a deterministic key — without
/// one, a re-delivered queue message would double-send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "template", rename_all_fields = "camelCase")]
pub enum EmailJob {
    #[serde(rename = "password_reset")]
    PasswordReset { to: String, expires_at: String, delivery_key: String, reset_url: String },
    #[serde(rename = "oidc_link")]
    OidcLink {
        to: String,
        expires_at: String,
        delivery_key: String,
        link_url: String,
        provider_name: String,
    },
}

impl EmailJob {
    /// Recipient address (`to`).
    #[must_use]
    pub fn to(&self) -> &str {
        match self {
            Self::PasswordReset { to, .. } | Self::OidcLink { to, .. } => to,
        }
    }

    /// Template discriminator string stored on the delivery claim row.
    #[must_use]
    pub fn template(&self) -> &'static str {
        match self {
            Self::PasswordReset { .. } => TEMPLATE_PASSWORD_RESET,
            Self::OidcLink { .. } => TEMPLATE_OIDC_LINK,
        }
    }

    /// Idempotency key of the send.
    #[must_use]
    pub fn delivery_key(&self) -> &str {
        match self {
            Self::PasswordReset { delivery_key, .. } | Self::OidcLink { delivery_key, .. } => {
                delivery_key
            }
        }
    }

    /// Raw expiry timestamp as enqueued (ISO-8601 string).
    #[must_use]
    pub fn expires_at(&self) -> &str {
        match self {
            Self::PasswordReset { expires_at, .. } | Self::OidcLink { expires_at, .. } => {
                expires_at
            }
        }
    }
}

/// Thrown when a dequeued `email.send` payload does not match [`EmailJob`].
///
/// Message parity: `invalid email job payload: ${detail}` with one readable
/// `"path: message"` entry per issue, so the failed job's last error explains
/// what was malformed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid email job payload: {detail}")]
pub struct InvalidEmailJobError {
    detail: String,
}

impl InvalidEmailJobError {
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self { detail: detail.into() }
    }

    /// The per-issue detail after the fixed prefix.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Field shapes mirrored from `emailJobBaseShape` + variant extras. Unknown
/// fields are stripped (serde default), matching the TS zod objects.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordResetFields {
    to: String,
    expires_at: String,
    delivery_key: String,
    reset_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OidcLinkFields {
    to: String,
    expires_at: String,
    delivery_key: String,
    link_url: String,
    provider_name: String,
}

/// Parse an untrusted queue payload into an [`EmailJob`], producing a readable
/// [`InvalidEmailJobError`] instead of an opaque serde error so the failed
/// job's last error explains what was malformed (TS issue #308 boundary).
pub fn parse_email_job(data: &Value) -> Result<EmailJob, InvalidEmailJobError> {
    let Some(object) = data.as_object() else {
        return Err(InvalidEmailJobError::new("(payload): expected an object"));
    };
    match object.get("template").and_then(Value::as_str) {
        Some(TEMPLATE_PASSWORD_RESET) => {
            let fields: PasswordResetFields = strict_from(object)?;
            let mut issues = Vec::new();
            check_min_len("to", &fields.to, &mut issues);
            check_min_len("expiresAt", &fields.expires_at, &mut issues);
            check_min_len("deliveryKey", &fields.delivery_key, &mut issues);
            check_min_len("resetUrl", &fields.reset_url, &mut issues);
            if !issues.is_empty() {
                return Err(InvalidEmailJobError::new(issues.join("; ")));
            }
            Ok(EmailJob::PasswordReset {
                to: fields.to,
                expires_at: fields.expires_at,
                delivery_key: fields.delivery_key,
                reset_url: fields.reset_url,
            })
        }
        Some(TEMPLATE_OIDC_LINK) => {
            let fields: OidcLinkFields = strict_from(object)?;
            let mut issues = Vec::new();
            check_min_len("to", &fields.to, &mut issues);
            check_min_len("expiresAt", &fields.expires_at, &mut issues);
            check_min_len("deliveryKey", &fields.delivery_key, &mut issues);
            check_min_len("linkUrl", &fields.link_url, &mut issues);
            check_min_len("providerName", &fields.provider_name, &mut issues);
            if !issues.is_empty() {
                return Err(InvalidEmailJobError::new(issues.join("; ")));
            }
            Ok(EmailJob::OidcLink {
                to: fields.to,
                expires_at: fields.expires_at,
                delivery_key: fields.delivery_key,
                link_url: fields.link_url,
                provider_name: fields.provider_name,
            })
        }
        Some(other) => Err(InvalidEmailJobError::new(format!(
            "template: unknown template \"{other}\", expected \"{TEMPLATE_PASSWORD_RESET}\" or \"{TEMPLATE_OIDC_LINK}\""
        ))),
        None => Err(InvalidEmailJobError::new(
            "(payload): missing or invalid \"template\" discriminator",
        )),
    }
}

fn strict_from<T: serde::de::DeserializeOwned>(
    object: &serde_json::Map<String, Value>,
) -> Result<T, InvalidEmailJobError> {
    serde_json::from_value(Value::Object(object.clone()))
        .map_err(|err| InvalidEmailJobError::new(err.to_string()))
}

fn check_min_len(field: &str, value: &str, issues: &mut Vec<String>) {
    // zod `.min(1)` parity message text.
    if value.is_empty() {
        issues.push(format!("{field}: String must contain at least 1 character(s)"));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn password_reset_json() -> Value {
        json!({
            "template": "password_reset",
            "to": "alice@example.test",
            "resetUrl": "https://hoot.example.test/reset-password?token=abc",
            "expiresAt": "2026-06-01T12:00:00.000Z",
            "deliveryKey": "password-reset-1",
        })
    }

    fn oidc_link_json() -> Value {
        json!({
            "template": "oidc_link",
            "to": "alice@example.test",
            "linkUrl": "https://hoot.example.test/api/auth/oidc/link/confirm?token=abc",
            "providerName": "Example IdP",
            "expiresAt": "2026-06-01T12:00:00.000Z",
            "deliveryKey": "oidc-link-1",
        })
    }

    #[test]
    fn accepts_both_well_formed_job_variants() {
        assert_eq!(
            parse_email_job(&password_reset_json()).unwrap(),
            EmailJob::PasswordReset {
                to: "alice@example.test".to_owned(),
                expires_at: "2026-06-01T12:00:00.000Z".to_owned(),
                delivery_key: "password-reset-1".to_owned(),
                reset_url: "https://hoot.example.test/reset-password?token=abc".to_owned(),
            }
        );
        assert_eq!(
            parse_email_job(&oidc_link_json()).unwrap(),
            EmailJob::OidcLink {
                to: "alice@example.test".to_owned(),
                expires_at: "2026-06-01T12:00:00.000Z".to_owned(),
                delivery_key: "oidc-link-1".to_owned(),
                link_url: "https://hoot.example.test/api/auth/oidc/link/confirm?token=abc"
                    .to_owned(),
                provider_name: "Example IdP".to_owned(),
            }
        );
    }

    #[test]
    fn strips_the_telemetry_context_carrier_stamped_at_enqueue() {
        let mut on_the_wire = password_reset_json();
        on_the_wire["telemetry"] = json!({ "requestId": "req-1" });
        assert_eq!(
            parse_email_job(&on_the_wire).unwrap(),
            parse_email_job(&password_reset_json()).unwrap()
        );

        // Stripping also applies to the oidc_link variant.
        let mut oidc_extra = oidc_link_json();
        oidc_extra["telemetry"] = json!({ "requestId": "req-2" });
        assert_eq!(
            parse_email_job(&oidc_extra).unwrap(),
            parse_email_job(&oidc_link_json()).unwrap()
        );
    }

    #[test]
    fn rejects_a_payload_missing_its_mandatory_delivery_key() {
        let mut without_key = password_reset_json();
        without_key.as_object_mut().unwrap().remove("deliveryKey");
        let err = parse_email_job(&without_key).unwrap_err();
        assert!(err.to_string().contains("deliveryKey"), "{err}");
    }

    #[test]
    fn rejects_an_unknown_template_with_a_readable_error() {
        let mut blast = password_reset_json();
        blast["template"] = json!("marketing_blast");
        let err = parse_email_job(&blast).unwrap_err();
        assert!(err.to_string().contains("invalid email job payload"), "{err}");
        assert!(err.to_string().contains("template"), "{err}");
        assert!(err.detail().contains("marketing_blast"), "{err}");
    }

    #[test]
    fn rejects_non_object_payloads() {
        for bad in [Value::Null, json!("password_reset"), json!([]), json!(42)] {
            let err = parse_email_job(&bad).unwrap_err();
            assert_eq!(err.detail(), "(payload): expected an object", "payload={bad}");
        }
    }

    #[test]
    fn rejects_a_missing_template_discriminator() {
        let mut naked = oidc_link_json();
        naked.as_object_mut().unwrap().remove("template");
        let err = parse_email_job(&naked).unwrap_err();
        assert!(err.detail().contains("\"template\""), "{err}");
    }

    #[test]
    fn rejects_a_template_field_mismatch() {
        let mut without_link = oidc_link_json();
        without_link.as_object_mut().unwrap().remove("linkUrl");
        let err = parse_email_job(&without_link).unwrap_err();
        assert!(err.to_string().contains("linkUrl"), "{err}");
    }

    #[test]
    fn rejects_empty_strings_like_zod_min_one() {
        let mut empty_to = password_reset_json();
        empty_to["to"] = json!("");
        let err = parse_email_job(&empty_to).unwrap_err();
        assert!(err.detail().contains("to: String must contain at least 1 character(s)"), "{err}");

        let mut empty_provider = oidc_link_json();
        empty_provider["providerName"] = json!(" ");
        assert!(
            parse_email_job(&empty_provider).is_ok(),
            "blank-but-non-empty passes .min(1) like zod"
        );
    }

    #[test]
    fn serializes_with_template_tag_and_camel_case_fields() {
        let value = serde_json::to_value(EmailJob::OidcLink {
            to: "a@b.test".to_owned(),
            expires_at: "2026-06-01T12:00:00.000Z".to_owned(),
            delivery_key: "k".to_owned(),
            link_url: "https://x.test/l".to_owned(),
            provider_name: "P".to_owned(),
        })
        .unwrap();
        assert_eq!(value["template"], json!("oidc_link"));
        assert_eq!(value["expiresAt"], json!("2026-06-01T12:00:00.000Z"));
        assert_eq!(value["deliveryKey"], json!("k"));
        assert_eq!(value["linkUrl"], json!("https://x.test/l"));
        assert_eq!(value["providerName"], json!("P"));
    }

    #[test]
    fn accessors_expose_claim_columns() {
        let job = parse_email_job(&oidc_link_json()).unwrap();
        assert_eq!(job.template(), TEMPLATE_OIDC_LINK);
        assert_eq!(job.to(), "alice@example.test");
        assert_eq!(job.delivery_key(), "oidc-link-1");
        assert_eq!(job.expires_at(), "2026-06-01T12:00:00.000Z");
    }
}
