//! One-time, email-delivered auth tokens (`hoot_email_` prefixed). Port of
//! `packages/auth/src/email-tokens.ts`: creation invalidates prior unconsumed
//! tokens for the same purpose in one tx; consumption is an atomic
//! `UPDATE … RETURNING` gated on unconsumed + unexpired; password reset
//! consumes the token, rehashes the password and revokes sessions in one tx.

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use db::{AuthEmailTokenRow, Db};
use types::AuthEmailTokenPurpose;

use crate::error::AuthResult;
use crate::password::hash_password;
use crate::secret::{random_secret, sha256_hex};

fn to_db_purpose(purpose: AuthEmailTokenPurpose) -> db::AuthEmailTokenPurpose {
    match purpose {
        AuthEmailTokenPurpose::PasswordReset => db::AuthEmailTokenPurpose::PasswordReset,
        AuthEmailTokenPurpose::OidcLink => db::AuthEmailTokenPurpose::OidcLink,
    }
}

/// `hashAuthEmailToken` — only SHA-256 hashes are stored.
pub fn hash_auth_email_token(secret: &str) -> String {
    sha256_hex(secret)
}

/// `generateAuthEmailTokenSecret`.
pub fn generate_auth_email_token_secret() -> String {
    random_secret("hoot_email_")
}

/// Input for [`create_auth_email_token`] (`CreateAuthEmailTokenInput`).
#[derive(Debug, Clone)]
pub struct CreateAuthEmailTokenInput {
    pub purpose: AuthEmailTokenPurpose,
    pub user_id: Uuid,
    pub email: String,
    pub ttl_seconds: i64,
    pub metadata: Option<serde_json::Value>,
}

/// A created token row plus the one-time secret to email.
#[derive(Debug, Clone)]
pub struct CreatedAuthEmailToken {
    pub token: AuthEmailTokenRow,
    pub secret: String,
}

/// Create a one-time auth email token, invalidating prior unconsumed tokens
/// for the same user+purpose within one transaction.
pub async fn create_auth_email_token(
    db: &Db,
    input: &CreateAuthEmailTokenInput,
) -> AuthResult<CreatedAuthEmailToken> {
    let secret = generate_auth_email_token_secret();
    let now = Utc::now();
    let expires_at = now + Duration::seconds(input.ttl_seconds);

    let mut tx = db.pool().begin().await?;
    sqlx::query(
        "UPDATE auth_email_tokens SET consumed_at = $1, updated_at = now() \
         WHERE user_id = $2 AND purpose = $3 AND consumed_at IS NULL",
    )
    .bind(now)
    .bind(input.user_id)
    .bind(to_db_purpose(input.purpose))
    .execute(&mut *tx)
    .await?;

    let token: AuthEmailTokenRow = sqlx::query_as(
        "INSERT INTO auth_email_tokens (purpose, user_id, email, token_hash, expires_at, metadata) \
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING *",
    )
    .bind(to_db_purpose(input.purpose))
    .bind(input.user_id)
    .bind(&input.email)
    .bind(sha256_hex(&secret))
    .bind(expires_at)
    .bind(input.metadata.clone().unwrap_or_else(|| serde_json::json!({})))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(CreatedAuthEmailToken { token, secret })
}

/// Atomically consume a token: `UPDATE … SET consumed_at WHERE unconsumed AND
/// unexpired RETURNING *` — concurrent consumers see at most one success
/// (`consumeAuthEmailToken`).
pub async fn consume_auth_email_token(
    db: &Db,
    purpose: AuthEmailTokenPurpose,
    secret: &str,
) -> AuthResult<Option<AuthEmailTokenRow>> {
    let now = Utc::now();
    let token = sqlx::query_as::<_, AuthEmailTokenRow>(
        "UPDATE auth_email_tokens SET consumed_at = $1, updated_at = now() \
         WHERE purpose = $2 AND token_hash = $3 AND consumed_at IS NULL AND expires_at > $1 \
         RETURNING *",
    )
    .bind(now)
    .bind(to_db_purpose(purpose))
    .bind(sha256_hex(secret))
    .fetch_optional(db.pool())
    .await?;
    Ok(token)
}

/// Outcome of [`reset_password_with_token`].
#[derive(Debug, Clone)]
pub struct PasswordResetOutcome {
    pub user_id: Uuid,
}

/// Consume a password-reset token, set the new argon2id hash and revoke all
/// active sessions — all inside one transaction (`resetPasswordWithToken`).
pub async fn reset_password_with_token(
    db: &Db,
    secret: &str,
    password: &str,
) -> AuthResult<Option<PasswordResetOutcome>> {
    let now = Utc::now();
    let hash = hash_password(password).await?;
    let mut tx = db.pool().begin().await?;
    let token = sqlx::query_as::<_, AuthEmailTokenRow>(
        "UPDATE auth_email_tokens SET consumed_at = $1, updated_at = now() \
         WHERE purpose = 'password_reset' AND token_hash = $2 AND consumed_at IS NULL \
           AND expires_at > $1 \
         RETURNING *",
    )
    .bind(now)
    .bind(sha256_hex(secret))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(token) = token else { return Ok(None) };

    sqlx::query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1")
        .bind(token.user_id)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(token.user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(PasswordResetOutcome { user_id: token.user_id }))
}

/// Re-exported for callers matching the TS surface (`now` helper parity).
pub fn utc_now() -> DateTime<Utc> {
    Utc::now()
}
