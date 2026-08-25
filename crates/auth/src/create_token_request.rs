//! Create-API-token request normalization. Port of
//! `packages/auth/src/create-token-request.ts`: default type and 90-day TTL,
//! explicit expiry choices preserved (including "never expires").

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer};
use types::{TokenGrant, TokenType};

/// 90 days in milliseconds — the default token lifetime.
pub const DEFAULT_TOKEN_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// Raw request body (`CreateApiTokenRequestInput`). `expires_at` is tri-state:
/// absent → default TTL, `null` → never expires, present → exact instant.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiTokenRequestInput {
    pub name: String,
    #[serde(default)]
    pub token_type: Option<TokenType>,
    #[serde(default)]
    pub grants: Vec<TokenGrant>,
    #[serde(default, deserialize_with = "deserialize_opt_datetime")]
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

/// Deserialize a JSON field into Rust's double `Option`, distinguishing
/// missing/null from an actual value.
fn deserialize_opt_datetime<'de, D>(
    deserializer: D,
) -> Result<Option<Option<DateTime<Utc>>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value: Option<DateTime<Utc>> = Option::deserialize(deserializer)?;
    Ok(Some(value))
}

/// Fully resolved create-token request (`ResolvedCreateApiTokenRequest`).
#[derive(Debug, Clone)]
pub struct ResolvedCreateApiTokenRequest {
    pub name: String,
    pub token_type: TokenType,
    pub grants: Vec<TokenGrant>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Apply defaults exactly like the TS (`resolveCreateApiTokenRequest`):
/// `type ?? "personal"` and, when `expiresAt` is absent, `now + 90d`.
pub fn resolve_create_api_token_request(
    body: CreateApiTokenRequestInput,
    now: DateTime<Utc>,
) -> ResolvedCreateApiTokenRequest {
    ResolvedCreateApiTokenRequest {
        name: body.name,
        token_type: body.token_type.unwrap_or(TokenType::Personal),
        grants: body.grants,
        expires_at: match body.expires_at {
            // Field absent → default 90-day TTL.
            None => Some(now + Duration::milliseconds(DEFAULT_TOKEN_TTL_MS)),
            // Explicit null (never expires) or an exact instant.
            Some(explicit) => explicit,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 2, 12, 0, 0).unwrap()
    }

    fn parse(json: &str) -> CreateApiTokenRequestInput {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn defaults_token_type_and_90_day_expiry() {
        // Port of packages/auth/src/create-token-request.test.ts.
        let request = resolve_create_api_token_request(parse(r#"{"name":"ci"}"#), now());
        assert_eq!(request.name, "ci");
        assert_eq!(request.token_type, TokenType::Personal);
        assert!(request.grants.is_empty());
        assert_eq!(
            request.expires_at.unwrap().timestamp_millis(),
            now().timestamp_millis() + DEFAULT_TOKEN_TTL_MS
        );
    }

    #[test]
    fn preserves_explicit_grants_and_type() {
        let request = resolve_create_api_token_request(
            parse(
                r#"{"name":"reader","tokenType":"robot",
                    "grants":[{"permission":"repository.read","repository":"packages"}]}"#,
            ),
            now(),
        );
        assert_eq!(request.token_type, TokenType::Robot);
        assert_eq!(request.grants.len(), 1);
        assert_eq!(request.grants[0].repository.as_deref(), Some("packages"));
        assert_eq!(request.grants[0].permission, types::PermissionKey::RepositoryRead);
    }

    #[test]
    fn preserves_explicit_expiry_choices() {
        let expires_at = Utc.with_ymd_and_hms(2026, 7, 1, 0, 0, 0).unwrap();
        let explicit = resolve_create_api_token_request(
            parse(&format!(r#"{{"name":"admin","expiresAt":"{}"}}"#, expires_at.to_rfc3339())),
            now(),
        );
        assert_eq!(explicit.expires_at, Some(expires_at));

        // null → never expires.
        let forever = resolve_create_api_token_request(
            parse(r#"{"name":"forever","expiresAt":null}"#),
            now(),
        );
        assert_eq!(forever.expires_at, None);
    }
}
