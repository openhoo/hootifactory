//! Registry bearer-token service (RS256 JWTs). Port of
//! `packages/auth/src/registry-jwt.ts` on top of `jsonwebtoken`: a configured
//! PKCS8/SPKI keypair is used when present, otherwise an ephemeral RSA-2048
//! pair is generated once per process with a loud warning. Verification is
//! algorithm-pinned; a malformed `access` claim degrades to deny-all `[]`.

use std::sync::LazyLock;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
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

enum SigningKeys {
    Configured { encoding: EncodingKey, decoding: DecodingKey, public: RsaPublicKey },
    Ephemeral { encoding: EncodingKey, decoding: DecodingKey, public: RsaPublicKey },
}

impl SigningKeys {
    fn kid(&self) -> &'static str {
        match self {
            Self::Configured { .. } => "configured",
            Self::Ephemeral { .. } => "ephemeral",
        }
    }
    fn encoding(&self) -> &EncodingKey {
        match self {
            Self::Configured { encoding, .. } | Self::Ephemeral { encoding, .. } => encoding,
        }
    }
    fn decoding(&self) -> &DecodingKey {
        match self {
            Self::Configured { decoding, .. } | Self::Ephemeral { decoding, .. } => decoding,
        }
    }
    fn public(&self) -> &RsaPublicKey {
        match self {
            Self::Configured { public, .. } | Self::Ephemeral { public, .. } => public,
        }
    }
}

static KEYS: LazyLock<SigningKeys> = LazyLock::new(build_keys);

fn build_keys() -> SigningKeys {
    // Keys depend on process configuration read at first use; the api layer
    // passes the same values it validated at startup via the env singleton.
    let env = match config::Env::from_env() {
        Ok(env) => env,
        Err(_) => return ephemeral_keys(true),
    };
    if let (Some(private_pem), Some(public_pem)) =
        (env.registry.jwt_private_key.clone(), env.registry.jwt_public_key.clone())
    {
        match configured_keys(&private_pem, &public_pem) {
            Ok(keys) => return keys,
            Err(error) => tracing::error!(
                target: "registry-jwt",
                "failed to load configured REGISTRY_JWT keys, falling back to ephemeral: {error}"
            ),
        }
    }
    let warn = !env.is_test();
    ephemeral_keys(warn)
}

fn configured_keys(private_pem: &str, public_pem: &str) -> AuthResult<SigningKeys> {
    let encoding = EncodingKey::from_rsa_pem(private_pem.as_bytes())
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PRIVATE_KEY: {e}")))?;
    let decoding = DecodingKey::from_rsa_pem(public_pem.as_bytes())
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PUBLIC_KEY: {e}")))?;
    let public = RsaPublicKey::from_public_key_pem(public_pem)
        .map_err(|e| AuthError::internal(format!("invalid REGISTRY_JWT_PUBLIC_KEY: {e}")))?;
    Ok(SigningKeys::Configured { encoding, decoding, public })
}

fn ephemeral_keys(warn: bool) -> SigningKeys {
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
    let mut rng = rand_08::rngs::OsRng;
    let private = RsaPrivateKey::new(&mut rng, 2048)
        .unwrap_or_else(|e| panic!("ephemeral registry JWT keygen failed: {e}"));
    let public = RsaPublicKey::from(&private);
    let private_pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap_or_else(|e| panic!("ephemeral key PEM encode failed: {e}"));
    let public_pem = public
        .to_public_key_pem(LineEnding::LF)
        .unwrap_or_else(|e| panic!("ephemeral key PEM encode failed: {e}"));
    SigningKeys::Ephemeral {
        encoding: EncodingKey::from_rsa_pem(private_pem.as_bytes())
            .unwrap_or_else(|e| panic!("ephemeral key import failed: {e}")),
        decoding: DecodingKey::from_rsa_pem(public_pem.as_bytes())
            .unwrap_or_else(|e| panic!("ephemeral key import failed: {e}")),
        public,
    }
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
    let keys: &'static SigningKeys = &KEYS;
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
        let data = jsonwebtoken::decode::<serde_json::Value>(&token, KEYS.decoding(), &validation)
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
pub async fn registry_jwks() -> AuthResult<serde_json::Value> {
    let keys: &'static SigningKeys = &KEYS;
    tokio::task::spawn_blocking(move || {
        let public = keys.public();
        // The public JWK never carries the private exponent.
        Ok(serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "n": b64url(&public.n().to_bytes_be()),
                "e": b64url(&public.e().to_bytes_be()),
                "kid": keys.kid(),
                "alg": "RS256",
                "use": "sig",
            }]
        }))
    })
    .await
    .map_err(|e| AuthError::internal(format!("jwks task panicked: {e}")))?
}
