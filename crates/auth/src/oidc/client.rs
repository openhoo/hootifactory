//! OIDC client plumbing on top of `openidconnect` 4: discovery cached in a
//! bounded LRU (32 entries, nothing cached on failure so a transient IdP/DNS
//! blip cannot poison the cache), `client_secret_post` auth, PKCE S256, and
//! the callback claim merge where id_token claims override UserInfo.
//!
//! Port of `packages/auth/src/oidc-client.ts`.

use std::borrow::Cow;
use std::sync::LazyLock;

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreGenderClaim, CoreProviderMetadata,
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EmptyAdditionalClaims, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde_json::Value;

use super::state::safe_oidc_return_to;
use super::types::{OidcCallbackClaims, OidcGroupGrant, OidcProviderConfig, SignedOidcState};
use crate::error::{AuthError, AuthResult};

/// Discovered-client type with discovery-populated endpoint states
/// (`authUrl = EndpointSet`, token/userinfo maybe-set).
pub(crate) type DiscoveredClient = CoreClient<
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;

const OIDC_CONFIG_CACHE_LIMIT: usize = 32;

static CONFIG_CACHE: LazyLock<
    hooti_core::BoundedLruCache<String, std::sync::Arc<DiscoveredClient>>,
> = LazyLock::new(|| {
    hooti_core::BoundedLruCache::try_new(OIDC_CONFIG_CACHE_LIMIT).unwrap_or_else(|e| panic!("{e}"))
});

/// The HTTP client used for all OIDC calls. The library re-exports its own
/// compatible reqwest version; redirect-following is disabled per the crate's
/// security guidance.
fn http_client() -> &'static openidconnect::reqwest::Client {
    static CLIENT: LazyLock<openidconnect::reqwest::Client> = LazyLock::new(|| {
        openidconnect::reqwest::Client::builder()
            .redirect(openidconnect::reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|e| panic!("oidc http client build failed: {e}"))
    });
    &CLIENT
}

async fn oidc_client_config(
    config: &OidcProviderConfig,
) -> AuthResult<std::sync::Arc<DiscoveredClient>> {
    let Some(client_secret) = &config.client_secret else {
        return Err(AuthError::internal("oidc: client secret is required"));
    };
    let cache_key = format!("{}\0{}\0{}", config.issuer, config.client_id, client_secret);
    if let Some(cached) = CONFIG_CACHE.get(&cache_key) {
        return Ok(cached);
    }

    // Discover; on failure nothing is cached — the identity of this attempt
    // never poisons later logins (TS evicts the rejected promise).
    let issuer = IssuerUrl::new(config.issuer.clone())
        .map_err(|e| AuthError::internal(format!("oidc: invalid issuer url: {e}")))?;
    let metadata = CoreProviderMetadata::discover_async(issuer, http_client())
        .await
        .map_err(|e| AuthError::internal(format!("oidc: discovery failed: {e}")))?;

    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(config.client_id.clone()),
        Some(ClientSecret::new(client_secret.clone())),
    )
    // Parity with TS `ClientSecretPost(...)`: credentials go in the request
    // body rather than Basic auth.
    .set_auth_type(openidconnect::AuthType::RequestBody);
    let shared = std::sync::Arc::new(client);
    CONFIG_CACHE.set(cache_key, shared.clone());
    Ok(shared)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Build the authorization-redirect URL plus the state to sign into the
/// login cookie (`createOidcAuthorizationRequest`). PKCE uses S256; default
/// TTL is 300 s.
pub async fn create_oidc_authorization_request(
    config: &OidcProviderConfig,
    redirect_uri: &str,
    return_to: &str,
    ttl_seconds: i64,
) -> AuthResult<(url::Url, SignedOidcState)> {
    let client = oidc_client_config(config).await?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let csrf = CsrfToken::new_random();
    let nonce = Nonce::new_random();

    let redirect = RedirectUrl::new(redirect_uri.to_owned())
        .map_err(|e| AuthError::internal(format!("oidc: invalid redirect uri: {e}")))?;
    let scopes: Vec<String> = if config.scopes.is_empty() {
        vec!["openid", "profile", "email", "groups"].into_iter().map(str::to_owned).collect()
    } else {
        config.scopes.clone()
    };
    let (url, state_token, nonce_token) = client
        .authorize_url(CoreAuthenticationFlow::AuthorizationCode, move || csrf, move || nonce)
        .set_redirect_uri(Cow::Owned(redirect))
        .set_pkce_challenge(challenge)
        .add_scopes(scopes.into_iter().map(Scope::new))
        .url();

    let state = SignedOidcState {
        state: state_token.secret().clone(),
        nonce: nonce_token.secret().clone(),
        code_verifier: verifier.secret().clone(),
        return_to: safe_oidc_return_to(Some(return_to)),
        expires_at: now_ms() + ttl_seconds * 1000,
    };
    Ok((url, state))
}

/// Exchange the callback code and resolve the effective claims
/// (`resolveOidcCallbackClaims`). UserInfo failures fail closed when an
/// access token was issued: proceeding would feed an authoritative-looking
/// empty groups result into group sync, stripping managed memberships on a
/// transient IdP failure.
pub async fn resolve_oidc_callback_claims(
    config: &OidcProviderConfig,
    current_url: &url::Url,
    expected: &SignedOidcState,
) -> AuthResult<OidcCallbackClaims> {
    let client = oidc_client_config(config).await?;

    // State must match what we signed into the cookie (constant-time compare).
    let returned_state =
        current_url.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.to_string());
    if !returned_state.is_some_and(|s| {
        use subtle::ConstantTimeEq;
        bool::from(s.as_bytes().ct_eq(expected.state.as_bytes()))
    }) {
        return Err(AuthError::internal("oidc: state mismatch"));
    }
    let code = current_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .ok_or_else(|| AuthError::internal("oidc: missing authorization code"))?;

    // Error responses come back as query parameters (`error=…`).
    if let Some((_, error)) = current_url.query_pairs().find(|(k, _)| k == "error") {
        return Err(AuthError::internal(format!("oidc: provider error {error}")));
    }

    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|e| AuthError::internal(format!("oidc: exchange failed: {e}")))?
        .set_pkce_verifier(PkceCodeVerifier::new(expected.code_verifier.clone()))
        .request_async(http_client())
        .await
        .map_err(|e| AuthError::internal(format!("oidc: token request failed: {e}")))?;

    let id_token =
        token.id_token().ok_or_else(|| AuthError::internal("oidc: missing id_token subject"))?;
    let expected_nonce = Nonce::new(expected.nonce.clone());
    let nonce_verifier = |claims_nonce: Option<&Nonce>| -> Result<(), String> {
        match claims_nonce {
            Some(nonce) if sha256_hex(nonce.secret()) == sha256_hex(expected_nonce.secret()) => {
                Ok(())
            }
            Some(_) => Err("oidc: nonce mismatch".to_owned()),
            None => Err("oidc: missing nonce".to_owned()),
        }
    };
    let id_claims = id_token
        .claims(&client.id_token_verifier(), nonce_verifier)
        .map_err(|e| AuthError::internal(format!("oidc: id_token verification failed: {e}")))?;
    let subject = id_claims.subject();

    // Merge `{ ...userInfo, ...idClaims }` — id_token wins on conflicts.
    let mut merged = serde_json::Map::new();
    // The exchange always yields an access token (`access_token()` is
    // infallible on `StandardTokenResponse`), so UserInfo is fetched whenever
    // the provider reached this code path. Fail closed on fetch errors.
    let user_info = match client
        .user_info(token.access_token().clone(), Some(subject.clone()))
        .map_err(|e| AuthError::internal(format!("oidc: userinfo unavailable: {e}")))?
        .request_async::<EmptyAdditionalClaims, _, CoreGenderClaim>(http_client())
        .await
    {
        Ok(user_info) => user_info,
        // An ID-token-only provider never returns an access token, so
        // reaching this handler means UserInfo was expected but could not
        // be fetched. Fail closed instead of syncing empty groups.
        Err(error) => {
            return Err(AuthError::internal(format!("oidc: failed to fetch userinfo: {error}")));
        }
    };
    merge_json(&mut merged, &serde_json::to_value(&user_info).unwrap_or_default());
    merge_json(&mut merged, &serde_json::to_value(id_claims).unwrap_or_default());
    let claims_value = Value::Object(merged);

    let groups = super::claim_path::extract_groups(&claims_value, &config.group_claim);
    let grants = map_grants(&groups, &config.group_mappings);
    Ok(OidcCallbackClaims {
        issuer: config.issuer.clone(),
        subject: subject.to_string(),
        email: super::claim_path::extract_string_claim(
            &claims_value,
            config.email_claim.as_deref().unwrap_or("email"),
        )
        .map(|email| email.to_lowercase()),
        email_verified: claims_value.get("email_verified") == Some(&Value::Bool(true)),
        username: super::claim_path::extract_string_claim(
            &claims_value,
            config.username_claim.as_deref().unwrap_or("preferred_username"),
        ),
        display_name: super::claim_path::extract_string_claim(&claims_value, "name"),
        groups,
        grants,
    })
}

fn map_grants(
    groups: &[String],
    mappings: &super::types::OidcGroupMappings,
) -> Vec<OidcGroupGrant> {
    super::claims::map_groups_to_org_groups(groups, mappings)
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input.as_bytes()))
}

/// Overlay-map merge: values from `overlay` replace `base` entries.
fn merge_json(base: &mut serde_json::Map<String, Value>, overlay: &Value) {
    if let Value::Object(entries) = overlay {
        for (key, value) in entries {
            base.insert(key.clone(), value.clone());
        }
    }
}
