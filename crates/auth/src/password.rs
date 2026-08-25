//! User password hashing via argon2id. Port of `packages/auth/src/password.ts`
//! (Bun.password.hash/verify): PHC strings stay `$argon2id$…` compatible, and
//! verification accepts legacy hashes with their own embedded parameters.

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng as SaltRng;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};

use crate::error::AuthResult;

/// Hash a plaintext password into an argon2id PHC string.
pub async fn hash_password(plain: &str) -> AuthResult<String> {
    // Blocking CPU work; keep it off the reactor.
    let plain = plain.to_owned();
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut SaltRng);
        Argon2::default()
            .hash_password(plain.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| crate::error::AuthError::internal(format!("failed to hash password: {e}")))
    })
    .await
    .map_err(|e| crate::error::AuthError::internal(format!("hash task panicked: {e}")))?
}

/// Verify a plaintext password against an argon2id PHC string (legacy
/// `$argon2id$` hashes included — their embedded parameters are honored).
/// Any malformed hash or verification failure is `false`, mirroring the TS
/// boolean contract.
pub async fn verify_password(plain: &str, hash: &str) -> AuthResult<bool> {
    let plain = plain.to_owned();
    let hash = hash.to_owned();
    tokio::task::spawn_blocking(move || {
        let parsed = match PasswordHash::new(&hash) {
            Ok(parsed) => parsed,
            Err(_) => return Ok(false),
        };
        Ok(Argon2::default().verify_password(plain.as_bytes(), &parsed).is_ok())
    })
    .await
    .map_err(|e| crate::error::AuthError::internal(format!("verify task panicked: {e}")))?
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hash_produces_argon2id_that_verifies() {
        // Port of packages/auth/src/password.test.ts.
        let hash = hash_password("correct horse battery staple").await.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &hash).await.unwrap());
    }

    #[tokio::test]
    async fn rejects_wrong_password() {
        let hash = hash_password("s3cret-pw").await.unwrap();
        assert!(!verify_password("wrong", &hash).await.unwrap());
    }

    #[tokio::test]
    async fn distinct_salted_hashes_for_same_password() {
        let a = hash_password("same").await.unwrap();
        let b = hash_password("same").await.unwrap();
        assert_ne!(a, b);
        assert!(verify_password("same", &a).await.unwrap());
        assert!(verify_password("same", &b).await.unwrap());
    }

    #[tokio::test]
    async fn verifies_phc_with_embedded_params() {
        // A hash produced with non-default cost parameters must verify via its
        // embedded params (the legacy-$argon2id$ compatibility contract), and
        // malformed hashes fail closed as `false`, never erroring.
        let legacy = tokio::task::spawn_blocking(|| {
            use argon2::password_hash::SaltString;
            use argon2::password_hash::rand_core::OsRng as SaltRng;
            use argon2::{Argon2, Params, PasswordHasher};

            let params = Params::new(8, 2, 1, None).unwrap_or_default();
            let salt = SaltString::generate(&mut SaltRng);
            Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password(b"legacy-secret", &salt)
                .map(|h| h.to_string())
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
        assert!(legacy.starts_with("$argon2id$"));
        assert!(verify_password("legacy-secret", &legacy).await.unwrap());
        assert!(!verify_password("wrong", &legacy).await.unwrap());
        assert!(!verify_password("x", "not-a-phc-string").await.unwrap());
    }
}
