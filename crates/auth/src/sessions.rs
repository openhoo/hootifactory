//! Server-side UI sessions. Port of `packages/auth/src/sessions.ts`.

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use db::{Db, SessionRow};

use crate::error::AuthResult;
use crate::secret::sha256_hex;

const DEFAULT_TTL_SECONDS: i64 = 60 * 60 * 24 * 7;

/// Options for [`create_session`] (`CreateSessionOptions`).
#[derive(Debug, Clone, Default)]
pub struct CreateSessionOptions {
    pub ttl_seconds: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// A freshly created session secret plus its expiry.
pub struct CreatedSession {
    pub secret: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for CreatedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never surface the raw session secret through debug output.
        f.debug_struct("CreatedSession")
            .field("secret", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Create a session for a user; only the SHA-256 hash of the secret is stored.
pub async fn create_session(
    db: &Db,
    user_id: Uuid,
    opts: CreateSessionOptions,
) -> AuthResult<CreatedSession> {
    let secret = crate::secret::random_secret("");
    let ttl = opts.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    let expires_at = Utc::now() + Duration::seconds(ttl);
    sqlx::query("INSERT INTO sessions (user_id, token_hash, expires_at, ip, user_agent) VALUES ($1,$2,$3,$4,$5)")
        .bind(user_id)
        .bind(sha256_hex(&secret))
        .bind(expires_at)
        .bind(opts.ip)
        .bind(opts.user_agent)
        .execute(db.pool())
        .await?;
    Ok(CreatedSession { secret, expires_at })
}

/// Resolve a presented session secret to its user, or `None` when revoked or
/// expired (`resolveSession`).
pub async fn resolve_session(db: &Db, secret: &str) -> AuthResult<Option<SessionRow>> {
    let row =
        sqlx::query_as::<_, SessionRow>("SELECT * FROM sessions WHERE token_hash = $1 LIMIT 1")
            .bind(sha256_hex(secret))
            .fetch_optional(db.pool())
            .await?;
    let Some(row) = row else { return Ok(None) };
    if row.revoked_at.is_some() || row.expires_at < Utc::now() {
        return Ok(None);
    }
    Ok(Some(row))
}

/// Revoke one session by secret.
pub async fn revoke_session(db: &Db, secret: &str) -> AuthResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE token_hash = $1")
        .bind(sha256_hex(secret))
        .execute(db.pool())
        .await?;
    Ok(())
}

/// Revoke every non-revoked session of a user (`activeSessionsForUser` scope).
pub async fn revoke_sessions_for_user(db: &Db, user_id: Uuid) -> AuthResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user_id)
        .execute(db.pool())
        .await?;
    Ok(())
}

/// The active-sessions predicate as SQL (shared with deactivation flows).
pub const ACTIVE_SESSIONS_FOR_USER_SQL: &str = "user_id = $1 AND revoked_at IS NULL";
