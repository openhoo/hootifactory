//! HMAC-signed cookie payloads for the OIDC flow. Port of
//! `packages/auth/src/oidc-state.ts`: `base64url(JSON).hex(HMAC-SHA256)`,
//! timing-safe signature comparison, strict schema, and expiry rejection.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::types::SignedOidcState;

fn hmac_hex(secret: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|e| panic!("hmac accepts any key length: {e}"));
    mac.update(body.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Sign any JSON payload into `base64url(json).hexhmac`
/// (`signHmacPayload`).
pub fn sign_hmac_payload<T: Serialize>(payload: &T, secret: &str) -> String {
    let body =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap_or_else(|e| panic!("{e}")));
    let signature = hmac_hex(secret, &body);
    format!("{body}.{signature}")
}

/// Verify a signed payload: exact two-part split, timing-safe signature
/// check, strict schema parse, then caller validation and expiry
/// (`expiresAt < now` rejects). Returns `None` on ANY failure.
pub fn verify_hmac_payload<T, F>(
    value: Option<&str>,
    secret: &str,
    now_ms: i64,
    validate: F,
) -> Option<T>
where
    T: DeserializeOwned + HasExpires,
    F: Fn(&T) -> bool,
{
    let value = value?;
    let mut parts = value.split('.');
    let (Some(body), Some(sig), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    if body.is_empty() || sig.is_empty() {
        return None;
    }
    let expected = hmac_hex(secret, body);
    if sig.len() != expected.len() || !bool::from(sig.as_bytes().ct_eq(expected.as_bytes())) {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: T = serde_json::from_slice(&decoded).ok()?;
    if !validate(&payload) {
        return None;
    }
    if payload.expires_at() < now_ms {
        return None;
    }
    Some(payload)
}

/// Expiry accessor shared by all signed payloads.
pub trait HasExpires {
    fn expires_at(&self) -> i64;
}

impl HasExpires for SignedOidcState {
    fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Restrict a redirect target to same-origin relative paths
/// (`safeOidcReturnTo`). Anything absolute, scheme-relative, or unparseable
/// collapses to `/`.
pub fn safe_oidc_return_to(value: Option<&str>) -> String {
    const BASE: &str = "http://hootifactory.local";
    let Some(value) = value.filter(|v| !v.is_empty()) else { return "/".to_owned() };
    if !value.starts_with('/') || value.starts_with("//") {
        return "/".to_owned();
    }
    let parsed = url::Url::options()
        .base_url(Some(&url::Url::parse(BASE).unwrap_or_else(|e| panic!("{e}"))))
        .parse(value);
    match parsed {
        Ok(parsed) => {
            if parsed.origin() != url::Url::parse(BASE).unwrap_or_else(|e| panic!("{e}")).origin() {
                return "/".to_owned();
            }
            let mut out = parsed.path().to_owned();
            if let Some(query) = parsed.query() {
                out.push('?');
                out.push_str(query);
            }
            if let Some(fragment) = parsed.fragment() {
                out.push('#');
                out.push_str(fragment);
            }
            if out.is_empty() { "/".to_owned() } else { out }
        }
        Err(_) => "/".to_owned(),
    }
}

/// Sign OIDC login state (`signOidcState`).
pub fn sign_oidc_state(payload: &SignedOidcState, secret: &str) -> String {
    sign_hmac_payload(payload, secret)
}

/// Verify OIDC login state against schema + expiry (`verifyOidcState`).
pub fn verify_oidc_state(
    value: Option<&str>,
    secret: &str,
    now_ms: i64,
) -> Option<SignedOidcState> {
    verify_hmac_payload(value, secret, now_ms, SignedOidcState::validate_schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(now: i64) -> SignedOidcState {
        SignedOidcState {
            state: "state".to_owned(),
            nonce: "nonce".to_owned(),
            code_verifier: "verifier".to_owned(),
            return_to: "/".to_owned(),
            expires_at: now + 60_000,
        }
    }

    #[test]
    fn roundtrip_verifies_and_rejects_tampering_or_expiry() {
        // Port of packages/auth/src/oidc.test.ts (signed-state block).
        let now = 1_767_225_600_000i64;
        let signed = sign_oidc_state(&payload(now), "test-secret");
        assert_eq!(verify_oidc_state(Some(&signed), "test-secret", now), Some(payload(now)));

        // Corrupt the final signature character with a guaranteed-different
        // hex digit so the HMAC never matches.
        let tampered = format!(
            "{}{}",
            &signed[..signed.len() - 1],
            if signed.ends_with('0') { "1" } else { "0" }
        );
        assert_eq!(verify_oidc_state(Some(&tampered), "test-secret", now), None);
        assert_eq!(verify_oidc_state(Some(&signed), "wrong-secret", now), None);
        assert_eq!(verify_oidc_state(Some(&format!("{signed}.extra")), "test-secret", now), None);
        assert_eq!(verify_oidc_state(Some("not-json.signature"), "test-secret", now), None);
        assert_eq!(verify_oidc_state(Some(&signed), "test-secret", now + 61_000), None);

        // Unsafe returnTo fails the schema refine.
        let unsafe_payload =
            SignedOidcState { return_to: "https://evil.test".to_owned(), ..payload(now) };
        assert_eq!(
            verify_oidc_state(
                Some(&sign_oidc_state(&unsafe_payload, "test-secret")),
                "test-secret",
                now
            ),
            None
        );
        // Unknown extra fields fail the strict schema.
        let with_extra = serde_json::json!({
            "state": "state", "nonce": "nonce", "codeVerifier": "v",
            "returnTo": "/", "expiresAt": now + 60_000, "extra": true
        });
        assert!(
            serde_json::from_value::<SignedOidcState>(with_extra).is_err(),
            "deny_unknown_fields must reject extras"
        );
    }

    #[test]
    fn return_to_validation_rejects_absolute_and_scheme_relative_urls() {
        assert_eq!(safe_oidc_return_to(Some("/repositories?x=1#top")), "/repositories?x=1#top");
        assert_eq!(safe_oidc_return_to(Some("https://evil.test")), "/");
        assert_eq!(safe_oidc_return_to(Some("//evil.test/path")), "/");
        assert_eq!(safe_oidc_return_to(Some("")), "/");
        assert_eq!(safe_oidc_return_to(None), "/");
        assert_eq!(safe_oidc_return_to(Some("/simple")), "/simple");
    }

    #[test]
    fn empty_body_is_rejected_before_signature_check() {
        assert_eq!(verify_oidc_state(Some(".deadbeef"), "k", 0), None);
        assert_eq!(verify_oidc_state(Some(""), "k", 0), None);
        assert_eq!(verify_oidc_state(Some("a.b.c.d"), "k", 0), None);
    }
}
