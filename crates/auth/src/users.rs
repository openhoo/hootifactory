//! Local-user creation and password authentication, with the login and
//! password-reset timing equalizers. Port of `packages/auth/src/users.ts`.

use tokio::sync::OnceCell;
use uuid::Uuid;

use db::{Db, UserRow};
use types::Principal;

use crate::error::AuthResult;
use crate::password::{hash_password, verify_password};

/// Input for [`create_local_user`].
#[derive(Debug, Clone)]
pub struct CreateLocalUserInput {
    pub username: String,
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
}

/// A user eligible for password reset (`PasswordResetUser`).
#[derive(Debug, Clone)]
pub struct PasswordResetUser {
    pub id: Uuid,
    pub email: String,
}

/// Create a user with a local argon2id password hash.
pub async fn create_local_user(db: &Db, input: &CreateLocalUserInput) -> AuthResult<UserRow> {
    let password_hash = hash_password(&input.password).await?;
    let user: UserRow = sqlx::query_as(
        "INSERT INTO users (username, email, display_name, password_hash) \
         VALUES ($1,$2,$3,$4) RETURNING *",
    )
    .bind(&input.username)
    .bind(&input.email)
    .bind(input.display_name.clone())
    .bind(password_hash)
    .fetch_one(db.pool())
    .await?;
    Ok(user)
}

/// Resolve an active user to its Principal, or `None`.
pub async fn user_principal_by_id(db: &Db, user_id: Uuid) -> AuthResult<Option<Principal>> {
    let row = sqlx::query_as::<_, (Uuid, String, bool)>(
        "SELECT id, username, is_active FROM users WHERE id = $1 LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(db.pool())
    .await?;
    let Some((id, username, is_active)) = row else { return Ok(None) };
    if !is_active {
        return Ok(None);
    }
    Ok(Some(Principal::User { user_id: id, username }))
}

/// Equalizes login timing for absent usernames by still running a full
/// password verify. The dummy hash is computed once per process
/// (`timingHash` in TS).
static DUMMY_PASSWORD_HASH: OnceCell<String> = OnceCell::const_new();
async fn timing_hash() -> String {
    DUMMY_PASSWORD_HASH
        .get_or_init(|| async {
            hash_password("hootifactory-timing-equalizer").await.unwrap_or_default()
        })
        .await
        .clone()
}

/// Verify credentials and return the user Principal on success.
/// Unknown usernames still run a dummy verify so response latency cannot
/// distinguish registered accounts (`authenticateUserPassword`).
pub async fn authenticate_user_password(
    db: &Db,
    username: &str,
    password: &str,
) -> AuthResult<Option<Principal>> {
    let row = sqlx::query_as::<_, (Uuid, Option<String>, bool)>(
        "SELECT id, password_hash, is_active FROM users WHERE username = $1 LIMIT 1",
    )
    .bind(username)
    .fetch_optional(db.pool())
    .await?;

    // Always run exactly one argon2 verify — against the stored hash when a
    // row exists and carries one, otherwise against the process-wide dummy.
    let (user_id, stored_hash, is_active) = match row {
        Some((id, hash, active)) => (Some(id), hash.filter(|h| !h.is_empty()), active),
        None => (None, Some(timing_hash().await), false),
    };
    let ok = verify_password(password, stored_hash.as_deref().unwrap_or("")).await?;
    if !is_active || stored_hash.is_none() || !ok {
        return Ok(None);
    }
    let Some(user_id) = user_id else { return Ok(None) };
    // Re-read the username for the canonical Principal shape.
    let (username,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(db.pool())
        .await?;
    Ok(Some(Principal::User { user_id, username }))
}

/// A user eligible for reset lookups by email (`findPasswordResetUser`).
pub async fn find_password_reset_user(
    db: &Db,
    email: &str,
) -> AuthResult<Option<PasswordResetUser>> {
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, email FROM users \
         WHERE email = $1 AND is_active AND password_hash IS NOT NULL LIMIT 1",
    )
    .bind(email)
    .fetch_optional(db.pool())
    .await?;
    Ok(row.map(|(id, email)| PasswordResetUser { id, email }))
}

/// Equalizes password-reset request timing for unknown/inactive emails by
/// doing work equivalent to the real request path without persisting anything
/// or sending mail: one sha256 over a fresh secret plus two read-only
/// round-trips mirroring the token-creation tx and the queue insert
/// (`dummyPasswordResetWork`).
pub async fn dummy_password_reset_work(db: &Db) -> AuthResult<()> {
    use sha2::{Digest, Sha256};
    let secret = crate::secret::random_secret("hoot_email_");
    let _ = Sha256::digest(secret.as_bytes());

    // Read-only transaction mirrors BEGIN/COMMIT + one round-trip.
    let mut tx = db.pool().begin().await?;
    sqlx::query("SELECT 1 FROM auth_email_tokens LIMIT 0").execute(&mut *tx).await?;
    tx.commit().await?;
    // Second read-only round-trip mirrors enqueueEmail.
    sqlx::query("SELECT 1 FROM auth_email_tokens LIMIT 0").execute(db.pool()).await?;
    Ok(())
}
