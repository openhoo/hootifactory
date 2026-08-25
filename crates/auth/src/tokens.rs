//! Opaque API tokens (`hoot_`-prefixed). Port of `packages/auth/src/tokens.ts`:
//! creation tx with `source='token'` grants (rejecting system.admin),
//! resolution with expiry/revocation/owner-active checks, canonical grant
//! sorting, debounced last-used bookkeeping, revoke, and rotate.

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use db::{ApiTokenRow, Db, PermissionGrantRow};
use hooti_core::BoundedLruCache;
use types::enums::TokenType;
use types::{PermissionKey, Principal, TokenGrant, TokenPrincipal};

use crate::error::{AuthError, AuthResult};
use crate::secret::random_secret;
use crate::sha256_hex;

/// The registry-wide opaque token prefix.
pub const TOKEN_PREFIX: &str = "hoot_";

/// `hashToken` — tokens are stored only as SHA-256 hex.
pub fn hash_token(secret: &str) -> String {
    sha256_hex(secret)
}

/// Result of [`generate_token_secret`] (`GeneratedToken`): the full secret is
/// returned exactly once; only hash + prefix are persisted.
#[derive(Debug, Clone)]
pub struct GeneratedToken {
    pub secret: String,
    pub prefix: String,
    pub hash: String,
}

/// Generate a high-entropy opaque token. Only the hash + prefix are persisted.
pub fn generate_token_secret() -> GeneratedToken {
    let secret = random_secret(TOKEN_PREFIX);
    let hash = sha256_hex(&secret);
    GeneratedToken { prefix: secret[..12].to_owned(), secret, hash }
}

/// Input for [`create_api_token`] (`CreateTokenInput`).
#[derive(Debug, Clone)]
pub struct CreateTokenInput {
    pub org_id: Uuid,
    pub owner_user_id: Option<Uuid>,
    pub name: String,
    pub token_type: Option<TokenType>,
    pub grants: Vec<TokenGrant>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// An API token joined with its owner's username and resolved grants.
#[derive(Debug, Clone)]
pub struct ApiTokenWithOwner {
    pub token: ApiTokenRow,
    pub owner_username: Option<String>,
    pub grants: Vec<TokenGrant>,
}

const TOKEN_LAST_USED_WRITE_INTERVAL_MS: i64 = 60_000;
const TOKEN_LAST_USED_CACHE_LIMIT: usize = 10_000;

/// Debounce marker per tokenId (epoch millis of last successful write).
static TOKEN_LAST_USED_WRITES: LazyLock<BoundedLruCache<String, i64>> = LazyLock::new(|| {
    BoundedLruCache::try_new(TOKEN_LAST_USED_CACHE_LIMIT).unwrap_or_else(|e| panic!("{e}"))
});

/// Create a token and its `source='token'` permission grants in one tx.
/// `system.admin` can never be granted to API tokens.
pub async fn create_api_token(
    db: &Db,
    input: &CreateTokenInput,
) -> AuthResult<(ApiTokenRow, String)> {
    let generated = generate_token_secret();
    let grants = &input.grants;
    if grants.iter().any(|g| g.permission == PermissionKey::SystemAdmin) {
        return Err(AuthError::internal("system.admin cannot be granted to API tokens"));
    }

    let mut tx = db.pool().begin().await?;
    let token_type = match input.token_type.unwrap_or(TokenType::Personal) {
        TokenType::Personal => db::TokenType::Personal,
        TokenType::Robot => db::TokenType::Robot,
    };
    let created: ApiTokenRow = sqlx::query_as(
        "INSERT INTO api_tokens \
         (org_id, owner_user_id, name, type, token_hash, token_prefix, expires_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *",
    )
    .bind(input.org_id)
    .bind(input.owner_user_id)
    .bind(&input.name)
    .bind(token_type)
    .bind(&generated.hash)
    .bind(&generated.prefix)
    .bind(input.expires_at)
    .fetch_one(&mut *tx)
    .await?;

    for grant in grants {
        sqlx::query(
            "INSERT INTO permission_grants \
             (org_id, token_id, permission, repository_pattern, package_pattern, \
              artifact_pattern, policy, token_target, target_token_id, source) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'token')",
        )
        .bind(input.org_id)
        .bind(created.id)
        .bind(grant.permission.as_str())
        .bind(&grant.repository)
        .bind(&grant.package)
        .bind(&grant.artifact)
        .bind(grant.policy.map(|p| p.to_string()))
        .bind(grant.token_target.map(|t| t.to_string()))
        .bind(grant.token_id.clone().and_then(|s| s.parse::<Uuid>().ok()))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok((created, generated.secret))
}

/// Convert a stored grant row into the wire `TokenGrant` shape.
pub fn permission_grant_to_token_grant(grant: &PermissionGrantRow) -> TokenGrant {
    let permission = grant.permission.parse().unwrap_or(PermissionKey::OrgRead);
    TokenGrant {
        permission,
        repository: grant.repository_pattern.clone(),
        package: grant.package_pattern.clone(),
        artifact: grant.artifact_pattern.clone(),
        policy: grant.policy.as_deref().and_then(|p| p.parse().ok()),
        token_target: grant.token_target.as_deref().and_then(|t| t.parse().ok()),
        token_id: grant.target_token_id.map(|id| id.to_string()),
    }
}

fn token_grant_sort_key(grant: &TokenGrant) -> String {
    let permission_order =
        types::PERMISSION_KEYS.iter().position(|k| *k == grant.permission.as_str()).unwrap_or(0);
    [
        format!("{permission_order:03}"),
        grant.repository.clone().unwrap_or_default(),
        grant.package.clone().unwrap_or_default(),
        grant.artifact.clone().unwrap_or_default(),
        grant.policy.map(|p| p.to_string()).unwrap_or_default(),
        grant.token_target.map(|t| t.to_string()).unwrap_or_default(),
        grant.token_id.clone().unwrap_or_default(),
    ]
    .join("\0")
}

/// Canonical deterministic ordering of grants (parity with TS sortTokenGrants).
pub fn sort_token_grants(mut grants: Vec<TokenGrant>) -> Vec<TokenGrant> {
    grants.sort_by_cached_key(token_grant_sort_key);
    grants
}

/// Sorted grants for one token (`getTokenGrants`).
pub async fn get_token_grants(db: &Db, token_id: Uuid) -> AuthResult<Vec<TokenGrant>> {
    let rows = sqlx::query_as::<_, PermissionGrantRow>(
        "SELECT * FROM permission_grants WHERE token_id = $1",
    )
    .bind(token_id)
    .fetch_all(db.pool())
    .await?;
    Ok(sort_token_grants(rows.iter().map(permission_grant_to_token_grant).collect()))
}

async fn token_grants_by_token_id(
    db: &Db,
    token_ids: &[Uuid],
) -> AuthResult<std::collections::HashMap<Uuid, Vec<TokenGrant>>> {
    let mut map: std::collections::HashMap<Uuid, Vec<TokenGrant>> =
        token_ids.iter().map(|id| (*id, Vec::new())).collect();
    if token_ids.is_empty() {
        return Ok(map);
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT * FROM permission_grants WHERE token_id IN (",
    );
    let mut sep = qb.separated(", ");
    for id in token_ids {
        sep.push_bind(*id);
    }
    qb.push(")");
    let rows = qb.build_query_as::<PermissionGrantRow>().fetch_all(db.pool()).await?;
    for row in &rows {
        let Some(token_id) = row.token_id else { continue };
        if let Some(grants) = map.get_mut(&token_id) {
            grants.push(permission_grant_to_token_grant(row));
        }
    }
    for grants in map.values_mut() {
        *grants = sort_token_grants(std::mem::take(grants));
    }
    Ok(map)
}

/// Fetch one token row by id.
pub async fn get_api_token_by_id(db: &Db, id: Uuid) -> AuthResult<Option<ApiTokenRow>> {
    let token = sqlx::query_as::<_, ApiTokenRow>("SELECT * FROM api_tokens WHERE id = $1 LIMIT 1")
        .bind(id)
        .fetch_optional(db.pool())
        .await?;
    Ok(token)
}

/// Token + owner username + grants (`getApiTokenWithOwner`).
pub async fn get_api_token_with_owner(db: &Db, id: Uuid) -> AuthResult<Option<ApiTokenWithOwner>> {
    let row = sqlx::query_as::<_, ApiTokenRow>(
        "SELECT api_tokens.* FROM api_tokens LEFT JOIN users ON api_tokens.owner_user_id = users.id \
         WHERE api_tokens.id = $1 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(db.pool())
    .await?;
    let Some(token) = row else { return Ok(None) };
    let owner_username: Option<String> = sqlx::query_scalar(
        "SELECT users.username FROM api_tokens LEFT JOIN users ON api_tokens.owner_user_id = users.id \
         WHERE api_tokens.id = $1",
    )
    .bind(id)
    .fetch_optional(db.pool())
    .await?;
    let grants = get_token_grants(db, token.id).await?;
    Ok(Some(ApiTokenWithOwner { token, owner_username, grants }))
}

async fn list_org_tokens_with_filter(
    db: &Db,
    org_id: Uuid,
    owner_user_id: Option<Uuid>,
) -> AuthResult<Vec<ApiTokenWithOwner>> {
    let rows: Vec<ApiTokenRow> = match owner_user_id {
        None => {
            sqlx::query_as("SELECT * FROM api_tokens WHERE org_id = $1 ORDER BY created_at DESC")
                .bind(org_id)
                .fetch_all(db.pool())
                .await?
        }
        Some(owner) => {
            sqlx::query_as(
                "SELECT * FROM api_tokens WHERE org_id = $1 AND owner_user_id = $2 \
                 ORDER BY created_at DESC",
            )
            .bind(org_id)
            .bind(owner)
            .fetch_all(db.pool())
            .await?
        }
    };

    // Owner usernames in a single query.
    let ids: Vec<Uuid> = rows.iter().map(|t| t.id).collect();
    let mut owners: std::collections::HashMap<Uuid, Option<String>> =
        std::collections::HashMap::new();
    if !ids.is_empty() {
        let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "SELECT t.id, u.username FROM api_tokens t \
             LEFT JOIN users u ON t.owner_user_id = u.id WHERE t.id IN (",
        );
        let mut sep = qb.separated(", ");
        for id in &ids {
            sep.push_bind(*id);
        }
        qb.push(")");
        let pairs: Vec<(Uuid, Option<String>)> = qb.build_query_as().fetch_all(db.pool()).await?;
        owners.extend(pairs);
    }

    let grants_by_token_id = token_grants_by_token_id(db, &ids).await?;
    Ok(rows
        .into_iter()
        .map(|token| ApiTokenWithOwner {
            owner_username: owners.get(&token.id).cloned().flatten(),
            grants: grants_by_token_id.get(&token.id).cloned().unwrap_or_default(),
            token,
        })
        .collect())
}

/// All tokens of an org, newest first (`listOrgTokens`).
pub async fn list_org_tokens(db: &Db, org_id: Uuid) -> AuthResult<Vec<ApiTokenWithOwner>> {
    list_org_tokens_with_filter(db, org_id, None).await
}

/// Tokens of an org owned by one user (`listOrgTokensOwnedBy`).
pub async fn list_org_tokens_owned_by(
    db: &Db,
    org_id: Uuid,
    owner_user_id: Uuid,
) -> AuthResult<Vec<ApiTokenWithOwner>> {
    list_org_tokens_with_filter(db, org_id, Some(owner_user_id)).await
}

/// Best-effort display-only bookkeeping, debounced to one write per minute per
/// token so install storms do not turn every read into a hot-row update.
/// Returns whether a write happened. (`recordTokenLastUsed`)
pub async fn record_token_last_used(
    db: &Db,
    token_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let now_ms = now.timestamp_millis();
    let key = token_id.to_string();
    if let Some(previous) = TOKEN_LAST_USED_WRITES.get(&key)
        && now_ms - previous < TOKEN_LAST_USED_WRITE_INTERVAL_MS
    {
        return Ok(false);
    }
    sqlx::query("UPDATE api_tokens SET last_used_at = $1 WHERE id = $2")
        .bind(now)
        .bind(token_id)
        .execute(db.pool())
        .await?;
    // Advance the debounce marker only after a successful write so a failed
    // update does not suppress the next attempt for the whole interval.
    TOKEN_LAST_USED_WRITES.set(key, now_ms);
    Ok(true)
}

/// Resolve a presented secret to a token Principal, or `None` when invalid,
/// expired, revoked, or its owner was deactivated. (`resolveToken`)
pub async fn resolve_token(db: &Db, secret: &str) -> AuthResult<Option<Principal>> {
    let Some(rest) = secret.strip_prefix(TOKEN_PREFIX) else { return Ok(None) };
    let _ = rest; // parity: prefix check only; lookup is by full-secret hash
    let hash = hash_token(secret);
    struct Joined {
        token: ApiTokenRow,
        owner_is_active: Option<bool>,
        owner_username: Option<String>,
    }
    impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for Joined {
        fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
            use sqlx::Row;
            Ok(Joined {
                token: ApiTokenRow::from_row(row)?,
                owner_is_active: row.try_get("owner_is_active")?,
                owner_username: row.try_get("owner_username")?,
            })
        }
    }

    let joined = sqlx::query_as::<_, Joined>(
        "SELECT api_tokens.*, users.is_active AS owner_is_active, users.username AS owner_username \
         FROM api_tokens LEFT JOIN users ON api_tokens.owner_user_id = users.id \
         WHERE api_tokens.token_hash = $1 LIMIT 1",
    )
    .bind(hash)
    .fetch_optional(db.pool())
    .await?;
    let Some(joined) = joined else { return Ok(None) };
    if joined.token.revoked_at.is_some() {
        return Ok(None);
    }
    if let Some(expires_at) = joined.token.expires_at
        && expires_at < Utc::now()
    {
        return Ok(None);
    }
    let mut owner_username: Option<String> = None;
    if joined.token.owner_user_id.is_some() {
        if !joined.owner_is_active.unwrap_or(false) {
            return Ok(None);
        }
        owner_username = joined.owner_username;
    }
    let grants = get_token_grants(db, joined.token.id).await?;

    let token = joined.token;
    // Best-effort, display-only bookkeeping; never fails the request.
    let db_clone = db.clone();
    drop(tokio::spawn(async move {
        let _ = record_token_last_used(&db_clone, token.id, Utc::now()).await;
    }));

    Ok(Some(Principal::Token(std::sync::Arc::new(TokenPrincipal {
        token_id: token.id.to_string(),
        org_id: token.org_id.to_string(),
        owner_user_id: token.owner_user_id.map(|id| id.to_string()),
        owner_username,
        name: Some(token.name.clone()),
        grants,
        is_robot: token.r#type == db::TokenType::Robot,
    }))))
}

/// Who performed a revocation/rotation (`TokenActor`).
#[derive(Debug, Clone, Default)]
pub struct TokenActor {
    pub user_id: Option<Uuid>,
    pub token_id: Option<Uuid>,
}

/// Revoke a token with actor attribution and an optional reason.
pub async fn revoke_token(
    db: &Db,
    id: Uuid,
    actor: TokenActor,
    reason: Option<&str>,
) -> AuthResult<()> {
    sqlx::query(
        "UPDATE api_tokens SET revoked_at = now(), revoked_by_user_id = $2, \
         revoked_by_token_id = $3, revocation_reason = $4, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(actor.user_id)
    .bind(actor.token_id)
    .bind(reason)
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Mint a fresh secret for an existing token, invalidating the old one.
/// Returns the updated row plus the new secret, or `None` when unknown id.
pub async fn rotate_token(
    db: &Db,
    id: Uuid,
    actor: TokenActor,
) -> AuthResult<Option<(ApiTokenRow, String)>> {
    let generated = generate_token_secret();
    let token: Option<ApiTokenRow> = sqlx::query_as(
        "UPDATE api_tokens SET token_hash = $2, token_prefix = $3, rotated_at = now(), \
         rotated_by_user_id = $4, rotated_by_token_id = $5, updated_at = now() \
         WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .bind(&generated.hash)
    .bind(&generated.prefix)
    .bind(actor.user_id)
    .bind(actor.token_id)
    .fetch_optional(db.pool())
    .await?;
    Ok(token.map(|token| (token, generated.secret)))
}
