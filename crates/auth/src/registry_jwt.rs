//! Registry bearer-token service (RS256 JWTs). Port of
//! `packages/auth/src/registry-jwt.ts` on top of `jsonwebtoken`: a configured
//! PKCS8/SPKI keypair is used when present, otherwise an ephemeral RSA-2048
//! pair is generated once per process with a loud warning. Verification is
//! algorithm-pinned; a malformed `access` claim degrades to deny-all `[]`.

use std::sync::OnceLock;

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{
    KeyPair as RsaKeyPair, KeySize as RsaKeySize, PublicKey as RsaPublicKey,
    PublicKeyComponents as RsaPublicKeyComponents,
};
use aws_lc_rs::signature::KeyPair as _;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::error::{AuthError, AuthResult};

/// The registry token service name — used as the JWT audience when minting
/// and verifying registry bearer tokens and advertised in module auth
/// challenges.
pub const REGISTRY_TOKEN_SERVICE: &str = "hootifactory";

/// One delegated access claim (`RegistryAccess` wire shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryAccessClaim {
    #[serde(rename = "type")]
    pub r#type: String,
    pub name: String,
    pub actions: Vec<String>,
}

/// The verified token payload subset (`VerifiedRegistryToken`).
#[derive(Debug, Clone, Default)]
pub struct VerifiedRegistryToken {
    pub subject: Option<String>,
    pub access: Vec<RegistryAccessClaim>,
}

#[derive(Debug, Clone, Copy)]
enum KeyOrigin {
    Configured,
    Ephemeral,
}

struct SigningKeys {
    encoding: EncodingKey,
    decoding: DecodingKey,
    public_modulus: Vec<u8>,
    public_exponent: Vec<u8>,
    origin: KeyOrigin,
}

impl SigningKeys {
    fn kid(&self) -> &'static str {
        match self.origin {
            KeyOrigin::Configured => "configured",
            KeyOrigin::Ephemeral => "ephemeral",
        }
    }

    fn encoding(&self) -> &EncodingKey {
        &self.encoding
    }

    fn decoding(&self) -> &DecodingKey {
        &self.decoding
    }

    fn public_components(&self) -> (&[u8], &[u8]) {
        (&self.public_modulus, &self.public_exponent)
    }
}

static KEYS: OnceLock<Result<SigningKeys, String>> = OnceLock::new();

fn signing_keys(env: &config::Env) -> AuthResult<&'static SigningKeys> {
    KEYS.get_or_init(|| build_keys(env).map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|error| AuthError::internal(error.clone()))
}

fn build_keys(env: &config::Env) -> AuthResult<SigningKeys> {
    match (&env.registry.jwt_private_key, &env.registry.jwt_public_key) {
        (Some(private_pem), Some(public_pem)) => configured_keys(private_pem, public_pem),
        (None, None) if !env.is_production() => ephemeral_keys(!env.is_test()),
        (None, None) => {
            Err(AuthError::internal("registry JWT signing keys are required in production"))
        }
        _ => Err(AuthError::internal(
            "registry JWT private and public keys must be configured together",
        )),
    }
}

/// Initialize and validate registry-token signing keys during service startup.
/// Configured key errors fail closed instead of silently changing token keys.
pub fn initialize_registry_signing_keys(env: &config::Env) -> AuthResult<()> {
    signing_keys(env).map(|_| ())
}

fn configured_keys(private_pem: &str, public_pem: &str) -> AuthResult<SigningKeys> {
    let private_der = pem::parse(private_pem)
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PRIVATE_KEY: {e}")))?;
    let private = match private_der.tag() {
        "PRIVATE KEY" => RsaKeyPair::from_pkcs8(private_der.contents()),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(private_der.contents()),
        tag => {
            return Err(AuthError::internal(format!(
                "invalid REGISTRY_JWT_PRIVATE_KEY PEM label: {tag}"
            )));
        }
    }
    .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PRIVATE_KEY: {e}")))?;
    let encoding = EncodingKey::from_rsa_pem(private_pem.as_bytes())
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PRIVATE_KEY: {e}")))?;
    let public_der = pem::parse(public_pem)
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PUBLIC_KEY: {e}")))?;
    let public = RsaPublicKey::from_der(public_der.contents())
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PUBLIC_KEY: {e}")))?;
    let components = RsaPublicKeyComponents::<Vec<u8>>::from(&public);
    let private_components = RsaPublicKeyComponents::<Vec<u8>>::from(private.public_key());
    if private_components.n != components.n || private_components.e != components.e {
        return Err(AuthError::internal(
            "REGISTRY_JWT_PRIVATE_KEY and REGISTRY_JWT_PUBLIC_KEY do not form a keypair",
        ));
    }
    let decoding = DecodingKey::from_rsa_raw_components(&components.n, &components.e);
    Ok(SigningKeys {
        encoding,
        decoding,
        public_modulus: components.n,
        public_exponent: components.e,
        origin: KeyOrigin::Configured,
    })
}

fn ephemeral_keys(warn: bool) -> AuthResult<SigningKeys> {
    // No configured keypair — generate an ephemeral one. Fine for a single
    // dev/test run; tokens won't verify across replicas and are invalidated
    // on restart. Production is required to configure keys (config schema);
    // warn loudly for any other environment.
    if warn {
        tracing::warn!(
            target: "registry-jwt",
            "REGISTRY_JWT_PRIVATE_KEY/PUBLIC_KEY unset — using an EPHEMERAL keypair. \
             Delegated registry bearer tokens will not survive restarts and are invalid \
             across multiple API replicas."
        );
    }
    let private = RsaKeyPair::generate(RsaKeySize::Rsa2048)
        .map_err(|e| AuthError::internal(format!("ephemeral registry JWT keygen failed: {e}")))?;
    let private_der = private
        .as_der()
        .map_err(|e| AuthError::internal(format!("ephemeral key DER encode failed: {e}")))?;
    let private_bytes = std::ops::Deref::deref(&private_der).as_ref().to_vec();
    let private_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", private_bytes));
    let components = RsaPublicKeyComponents::<Vec<u8>>::from(private.public_key());
    Ok(SigningKeys {
        encoding: EncodingKey::from_rsa_pem(private_pem.as_bytes())
            .map_err(|e| AuthError::internal(format!("ephemeral key import failed: {e}")))?,
        decoding: DecodingKey::from_rsa_raw_components(&components.n, &components.e),
        public_modulus: components.n,
        public_exponent: components.e,
        origin: KeyOrigin::Ephemeral,
    })
}

fn b64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Options for [`issue_registry_token`] (`IssueTokenOptions`).
#[derive(Debug, Clone)]
pub struct IssueTokenOptions {
    pub subject: String,
    pub access: Vec<RegistryAccessClaim>,
    /// The registry service name (`REGISTRY_TOKEN_SERVICE`).
    pub audience: String,
    pub ttl_seconds: Option<u64>,
}

/// Sign a delegated registry bearer token. `iss` is `REGISTRY_PUBLIC_URL`
/// from the validated environment.
pub async fn issue_registry_token(
    env: &config::Env,
    opts: IssueTokenOptions,
) -> AuthResult<String> {
    let keys = signing_keys(env)?;
    let issuer = env.registry.public_url.clone();
    let ttl_seconds = opts.ttl_seconds.unwrap_or(env.registry.jwt_ttl_seconds);
    tokio::task::spawn_blocking(move || {
        let now = chrono::Utc::now().timestamp();
        let header =
            Header { alg: Algorithm::RS256, kid: Some(keys.kid().to_owned()), ..Header::default() };
        let claims = serde_json::json!({
            "iss": issuer,
            "aud": opts.audience,
            "sub": opts.subject,
            "iat": now,
            "exp": now + i64::try_from(ttl_seconds).unwrap_or(300),
            "access": opts.access,
        });
        jsonwebtoken::encode(&header, &claims, keys.encoding())
            .map_err(|e| AuthError::internal(format!("failed to sign registry token: {e}")))
    })
    .await
    .map_err(|e| AuthError::internal(format!("sign task panicked: {e}")))?
}

/// Verify a registry bearer token. Algorithm-pinned RS256; issuer pinned to
/// `REGISTRY_PUBLIC_URL`; audience checked only when supplied; a malformed
/// `access` claim degrades to deny-all `[]`.
pub async fn verify_registry_token(
    env: &config::Env,
    token: &str,
    audience: Option<&str>,
) -> AuthResult<VerifiedRegistryToken> {
    let keys = signing_keys(env)?;
    let issuer = env.registry.public_url.clone();
    let audience: Option<String> = audience.map(str::to_owned);
    let token = token.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[issuer]);
        if let Some(audience) = &audience {
            validation.set_audience(&[audience]);
        } else {
            validation.aud = None;
        }
        let data = jsonwebtoken::decode::<serde_json::Value>(&token, keys.decoding(), &validation)
            .map_err(|e| AuthError::internal(format!("invalid registry token: {e}")))?;

        // Validate the wire shape of the access claim instead of trusting a
        // cast: malformed claims degrade to deny-all rather than throwing
        // deep inside the authorization decision.
        let access: Vec<RegistryAccessClaim> =
            serde_json::from_value(data.claims.get("access").cloned().unwrap_or_default())
                .unwrap_or_default();
        Ok(VerifiedRegistryToken {
            subject: data.claims.get("sub").and_then(|v| v.as_str()).map(str::to_owned),
            access,
        })
    })
    .await
    .map_err(|e| AuthError::internal(format!("verify task panicked: {e}")))?
}

/// Public JWKS for clients/peers to verify registry tokens. `kid` is
/// `"configured"` or `"ephemeral"` matching how the token header was signed.
pub async fn registry_jwks(env: &config::Env) -> AuthResult<serde_json::Value> {
    let keys = signing_keys(env)?;
    tokio::task::spawn_blocking(move || {
        let (modulus, exponent) = keys.public_components();
        // The public JWK never carries the private exponent.
        Ok(serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "n": b64url(modulus),
                "e": b64url(exponent),
                "kid": keys.kid(),
                "alg": "RS256",
                "use": "sig",
            }]
        }))
    })
    .await
    .map_err(|e| AuthError::internal(format!("jwks task panicked: {e}")))?
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn test_env() -> config::Env {
        config::Env::load_from([("NODE_ENV", "test")]).expect("test env")
    }

    fn token_options() -> IssueTokenOptions {
        IssueTokenOptions {
            subject: "user-1".to_owned(),
            access: vec![RegistryAccessClaim {
                r#type: "repository".to_owned(),
                name: "org/repo".to_owned(),
                actions: vec!["pull".to_owned(), "push".to_owned()],
            }],
            audience: REGISTRY_TOKEN_SERVICE.to_owned(),
            ttl_seconds: Some(60),
        }
    }

    #[test]
    fn production_refuses_missing_signing_keys_defensively() {
        let mut env = test_env();
        env.node_env = config::NodeEnv::Production;
        let Err(error) = build_keys(&env) else {
            panic!("production must require configured keys");
        };
        assert!(error.to_string().contains("required in production"));
    }

    #[test]
    fn configured_private_and_public_keys_must_match() {
        let private = RsaKeyPair::generate(RsaKeySize::Rsa2048).expect("private key");
        let other = RsaKeyPair::generate(RsaKeySize::Rsa2048).expect("public key");
        let private_der = private.as_der().expect("private DER");
        let public_der = other.public_key().as_der().expect("public DER");
        let private_pem = pem::encode(&pem::Pem::new(
            "PRIVATE KEY",
            std::ops::Deref::deref(&private_der).as_ref().to_vec(),
        ));
        let public_pem = pem::encode(&pem::Pem::new(
            "PUBLIC KEY",
            std::ops::Deref::deref(&public_der).as_ref().to_vec(),
        ));

        let Err(error) = configured_keys(&private_pem, &public_pem) else {
            panic!("keys must not match");
        };
        assert!(error.to_string().contains("do not form a keypair"));
    }

    #[tokio::test]
    async fn aws_lc_signed_token_round_trips_with_pinned_claims() {
        let env = test_env();
        let token = issue_registry_token(&env, token_options()).await.expect("issue token");
        let verified = verify_registry_token(&env, &token, Some(REGISTRY_TOKEN_SERVICE))
            .await
            .expect("verify token");

        assert_eq!(verified.subject.as_deref(), Some("user-1"));
        assert_eq!(verified.access, token_options().access);
    }

    #[tokio::test]
    async fn token_for_different_audience_is_rejected() {
        let env = test_env();
        let token = issue_registry_token(&env, token_options()).await.expect("issue token");

        assert!(verify_registry_token(&env, &token, Some("other-service")).await.is_err());
    }

    #[tokio::test]
    async fn jwks_matches_rs256_token_header_and_has_public_components() {
        let env = test_env();
        let token = issue_registry_token(&env, token_options()).await.expect("issue token");
        let header = jsonwebtoken::decode_header(&token).expect("decode header");
        let jwks = registry_jwks(&env).await.expect("load jwks");
        let key = &jwks["keys"][0];

        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.kid.as_deref(), key["kid"].as_str());
        assert_eq!(key["alg"], "RS256");
        assert!(key["n"].as_str().is_some_and(|n| !n.is_empty()));
        assert!(key["e"].as_str().is_some_and(|e| !e.is_empty()));
    }
}
