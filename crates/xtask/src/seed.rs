//! `xtask seed` — database seeding. Rust port of `scripts/seed.ts`.
//!
//! Seeds one demo organization plus its owner user, idempotently for
//! org / user / membership / owner grants:
//!
//! - `SEED_ORG`   organization slug (default `acme`)
//! - `SEED_USER`  owner username (default `admin`; REQUIRED in production)
//! - `SEED_PASS`  owner password (default `admin` outside production;
//!   REQUIRED in production)
//!
//! Outside production the owner password is reset to the seed password on
//! every run (so local logins stay predictable as admin / admin) and a fresh
//! owner API token is minted; the token secret is printed exactly once, to
//! stdout, as part of the final summary. Production runs never print
//! passwords or token secrets and never rewrite an existing user's password.
//!
//! Exit codes: 0 success, 1 seeding/validation failure, 2 usage error.

use std::collections::HashSet;

use auth::{
    CreateLocalUserInput, CreatePermissionGrantInput, CreateTokenInput, ORG_OWNER_PERMISSIONS,
    add_org_member, create_api_token, create_local_user, create_permission_grant, hash_password,
    permission_grants_for_user,
};
use config::Env;
use db::{Db, OrganizationRow, UserRow};
use types::{PermissionKey, TokenGrant};
use uuid::Uuid;

/// Well-known local-dev password so you can sign in without copying a
/// generated value. Only ever used outside production, and only when
/// `SEED_PASS` is unset (mirrors `DEV_DEFAULT_PASSWORD` in the TS script).
const DEV_DEFAULT_PASSWORD: &str = "admin";

const DEFAULT_ORG_SLUG: &str = "acme";
const DEFAULT_USERNAME: &str = "admin";
const ORG_DISPLAY_NAME: &str = "Acme Inc";
const USER_DISPLAY_NAME: &str = "Administrator";
const SEED_TOKEN_NAME: &str = "seed-token";

/// Grant source recorded for owner permission grants (the DB column default;
/// spelled out here so the seed contract is explicit).
const OWNER_GRANT_SOURCE: &str = "local";

/// Resolved seeding inputs (`SEED_*` environment plus dev defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeedConfig {
    org_slug: String,
    username: String,
    password: String,
    /// Whether the password came from `SEED_PASS` instead of the dev default.
    password_from_env: bool,
}

/// Whether the owner user was created or had its password reset this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserState {
    Created,
    Reset,
    Unchanged,
}

impl UserState {
    fn was_created(self) -> bool {
        matches!(self, Self::Created)
    }
}

/// `envNonEmpty` — trimmed environment value, empty counts as unset.
fn env_non_empty(get_env: impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get_env(name).map(|value| value.trim().to_owned()).filter(|value| !value.is_empty())
}

/// Resolve the seeding inputs. Production runs refuse to start without an
/// explicit `SEED_USER` and `SEED_PASS` (mirrors `seedPassword` in TS).
fn resolve_seed_config(
    get_env: impl Fn(&str) -> Option<String>,
    production: bool,
) -> Result<SeedConfig, String> {
    let org_slug =
        env_non_empty(&get_env, "SEED_ORG").unwrap_or_else(|| DEFAULT_ORG_SLUG.to_owned());
    let username = match env_non_empty(&get_env, "SEED_USER") {
        Some(username) => username,
        None if production => {
            return Err("SEED_USER is required when running `xtask seed` with \
                        NODE_ENV=production"
                .to_owned());
        }
        None => DEFAULT_USERNAME.to_owned(),
    };
    let (password, password_from_env) = match env_non_empty(&get_env, "SEED_PASS") {
        Some(password) => (password, true),
        None if production => {
            return Err("SEED_PASS is required when running `xtask seed` with \
                        NODE_ENV=production"
                .to_owned());
        }
        None => (DEV_DEFAULT_PASSWORD.to_owned(), false),
    };
    Ok(SeedConfig { org_slug, username, password, password_from_env })
}

/// API-token grants minted for the seed owner (`repository.*` across every
/// repository plus full `token.*` self-management), in TS script order.
fn seed_token_grants() -> Vec<TokenGrant> {
    use PermissionKey::{
        RepositoryDelete, RepositoryRead, RepositoryWrite, TokenCreate, TokenRead, TokenRevoke,
        TokenRotate,
    };
    [
        (RepositoryRead, Some("*")),
        (RepositoryWrite, Some("*")),
        (RepositoryDelete, Some("*")),
        (TokenRead, None),
        (TokenCreate, None),
        (TokenRotate, None),
        (TokenRevoke, None),
    ]
    .into_iter()
    .map(|(permission, repository)| TokenGrant {
        permission,
        repository: repository.map(str::to_owned),
        package: None,
        artifact: None,
        policy: None,
        token_target: None,
        token_id: None,
    })
    .collect()
}

/// Owner permission-grant rows for one org/user pair: one insert per
/// `ORG_OWNER_PERMISSIONS` key, scoped to the org and user, `source='local'`.
fn owner_grant_inputs(org_id: Uuid, user_id: Uuid) -> Vec<CreatePermissionGrantInput> {
    ORG_OWNER_PERMISSIONS
        .iter()
        .map(|permission| CreatePermissionGrantInput {
            org_id: Some(org_id),
            user_id: Some(user_id),
            group_id: None,
            token_id: None,
            permission: permission.as_str().to_owned(),
            repository_id: None,
            repository_pattern: None,
            package_pattern: None,
            artifact_pattern: None,
            policy: None,
            token_target: None,
            target_token_id: None,
            granted_by_user_id: None,
            source: Some(OWNER_GRANT_SOURCE.to_owned()),
        })
        .collect()
}

/// Entry point for `xtask seed`; returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    if let Some(arg) = args.first() {
        eprintln!(
            "seed: unexpected argument `{arg}`; seeding is configured via the \
             SEED_ORG / SEED_USER / SEED_PASS environment variables"
        );
        return 2;
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("seed: {error}");
            return 1;
        }
    };
    match runtime.block_on(seed_main()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("seed: {error}");
            1
        }
    }
}

async fn ensure_owner_access(database: &Db, org_id: Uuid, user_id: Uuid) -> Result<(), String> {
    let member: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM memberships WHERE user_id = $1 AND org_id = $2 LIMIT 1")
            .bind(user_id)
            .bind(org_id)
            .fetch_optional(database.pool())
            .await
            .map_err(|error| error.to_string())?;
    if member.is_none() {
        add_org_member(database, org_id, user_id).await.map_err(|error| error.to_string())?;
        println!("created admin membership");
    }
    let grants = permission_grants_for_user(database, user_id, Some(org_id))
        .await
        .map_err(|error| error.to_string())?;
    let existing: HashSet<String> = grants
        .iter()
        .filter(|grant| grant.user_id == Some(user_id) && grant.org_id == Some(org_id))
        .map(|grant| grant.permission.clone())
        .collect();
    for input in owner_grant_inputs(org_id, user_id) {
        if !existing.contains(&input.permission) {
            create_permission_grant(database, &input).await.map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

async fn seed_main() -> Result<(), String> {
    // TS order: the SEED_USER/SEED_PASS production guard fires before any
    // other validation, so a misconfigured production run fails on the seed
    // contract, not on unrelated environment gaps.
    let production = std::env::var("NODE_ENV").is_ok_and(|node_env| node_env == "production");
    let seed = resolve_seed_config(|name| std::env::var(name).ok(), production)?;
    let env = Env::from_env().map_err(|error| error.to_string())?;
    let database =
        Db::connect(&env.db).await.map_err(|error| format!("connect to database: {error}"))?;

    // ---- organization (lookup first so output order matches the TS script)
    let existing_org: Option<OrganizationRow> =
        sqlx::query_as("SELECT * FROM organizations WHERE slug = $1 LIMIT 1")
            .bind(&seed.org_slug)
            .fetch_optional(database.pool())
            .await
            .map_err(|error| error.to_string())?;
    let org = match existing_org {
        Some(org) => org,
        None => {
            let org: OrganizationRow = sqlx::query_as(
                "INSERT INTO organizations (slug, display_name) VALUES ($1,$2) RETURNING *",
            )
            .bind(&seed.org_slug)
            .bind(ORG_DISPLAY_NAME)
            .fetch_one(database.pool())
            .await
            .map_err(|error| error.to_string())?;
            println!("created org {}", seed.org_slug);
            org
        }
    };

    // ---- owner user (create, or reset password outside production)
    let existing_user: Option<UserRow> =
        sqlx::query_as("SELECT * FROM users WHERE username = $1 LIMIT 1")
            .bind(&seed.username)
            .fetch_optional(database.pool())
            .await
            .map_err(|error| error.to_string())?;
    let (user, user_state) = match existing_user {
        None => {
            let user = create_local_user(
                &database,
                &CreateLocalUserInput {
                    username: seed.username.clone(),
                    email: format!("{}@{}.test", seed.username, seed.org_slug),
                    password: seed.password.clone(),
                    display_name: Some(USER_DISPLAY_NAME.to_owned()),
                },
            )
            .await
            .map_err(|error| error.to_string())?;
            println!("created user {}", seed.username);
            (user, UserState::Created)
        }
        // Keep local logins predictable: re-seeding always resets the owner to
        // the seed password. Production never silently rewrites a password.
        Some(user) if !production => {
            let hash = hash_password(&seed.password).await.map_err(|error| error.to_string())?;
            sqlx::query("UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2")
                .bind(hash)
                .bind(user.id)
                .execute(database.pool())
                .await
                .map_err(|error| error.to_string())?;
            println!("reset password for user {}", seed.username);
            (user, UserState::Reset)
        }
        Some(user) => (user, UserState::Unchanged),
    };

    ensure_owner_access(&database, org.id, user.id).await?;

    // ---- owner API token (never minted in production)
    let token_secret = if production {
        None
    } else {
        let (_token, secret) = create_api_token(
            &database,
            &CreateTokenInput {
                org_id: org.id,
                owner_user_id: Some(user.id),
                name: SEED_TOKEN_NAME.to_owned(),
                token_type: None,
                grants: seed_token_grants(),
                expires_at: None,
            },
        )
        .await
        .map_err(|error| error.to_string())?;
        Some(secret)
    };

    print_summary(production, &seed, &org, user_state, token_secret.as_deref());
    Ok(())
}

/// Final summary block, mirroring the TS output. Secrets are printed only
/// outside production; production runs never print the password or token.
fn print_summary(
    production: bool,
    seed: &SeedConfig,
    org: &OrganizationRow,
    user_state: UserState,
    token_secret: Option<&str>,
) {
    println!("\n── seed complete ──────────────────────────────");
    println!("  org:    {}  ({})", org.slug, org.id);
    if production {
        println!(
            "  login:  {}  ({})",
            seed.username,
            if user_state.was_created() {
                "password set from SEED_PASS"
            } else {
                "existing user; password unchanged"
            }
        );
    } else {
        let mut tags: Vec<&str> = Vec::new();
        if !seed.password_from_env {
            tags.push("dev default");
        }
        if user_state == UserState::Reset {
            tags.push("password reset");
        }
        let suffix =
            if tags.is_empty() { String::new() } else { format!("  ({})", tags.join("; ")) };
        println!("  login:  {} / {}{}", seed.username, seed.password, suffix);
    }
    match token_secret {
        Some(secret) => println!("  token:  {secret}"),
        None => println!("  token:  not minted in production"),
    }
    println!("───────────────────────────────────────────────");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use types::PermissionKey;

    /// Environment fixture: map of name → value.
    fn from_map(map: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: std::collections::HashMap<String, String> =
            map.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect();
        move |name: &str| map.get(name).cloned()
    }

    #[test]
    fn dev_defaults_match_the_ts_script() {
        let seed = resolve_seed_config(from_map(&[]), false).expect("dev defaults resolve");
        assert_eq!(
            seed,
            SeedConfig {
                org_slug: "acme".to_owned(),
                username: "admin".to_owned(),
                password: "admin".to_owned(),
                password_from_env: false,
            }
        );
    }

    #[test]
    fn empty_and_whitespace_env_values_count_as_unset() {
        let seed = resolve_seed_config(
            from_map(&[("SEED_ORG", "  "), ("SEED_USER", ""), ("SEED_PASS", " ")]),
            false,
        )
        .expect("blank values fall back to defaults");
        assert_eq!(seed.org_slug, "acme");
        assert_eq!(seed.username, "admin");
        assert_eq!(seed.password, "admin");
        assert!(!seed.password_from_env);
    }

    #[test]
    fn explicit_env_values_win_and_are_trimmed() {
        let seed = resolve_seed_config(
            from_map(&[("SEED_ORG", " acme2 "), ("SEED_USER", "root"), ("SEED_PASS", "s3cret")]),
            false,
        )
        .expect("explicit values resolve");
        assert_eq!(seed.org_slug, "acme2");
        assert_eq!(seed.username, "root");
        assert_eq!(seed.password, "s3cret");
        assert!(seed.password_from_env);
    }

    #[test]
    fn production_requires_explicit_user_and_password() {
        let missing_user = resolve_seed_config(from_map(&[("SEED_PASS", "s3cret")]), true)
            .expect_err("production without SEED_USER refuses");
        assert!(missing_user.contains("SEED_USER"), "{missing_user}");
        let missing_pass = resolve_seed_config(from_map(&[("SEED_USER", "root")]), true)
            .expect_err("production without SEED_PASS refuses");
        assert!(missing_pass.contains("SEED_PASS"), "{missing_pass}");
        // Blank values do not satisfy the production requirement.
        let blank = resolve_seed_config(from_map(&[("SEED_USER", " "), ("SEED_PASS", "")]), true)
            .expect_err("blank production values refuse");
        assert!(blank.contains("SEED_USER"), "{blank}");
    }

    #[test]
    fn production_with_explicit_user_and_password_resolves() {
        let seed =
            resolve_seed_config(from_map(&[("SEED_USER", "root"), ("SEED_PASS", "s3cret")]), true)
                .expect("production with explicit values resolves");
        assert_eq!(seed.username, "root");
        assert_eq!(seed.password, "s3cret");
        assert!(seed.password_from_env);
    }

    #[test]
    fn token_grants_match_the_ts_seed_shape() {
        let grants = seed_token_grants();
        assert_eq!(grants.len(), 7);
        for grant in &grants[0..3] {
            assert_eq!(grant.repository.as_deref(), Some("*"), "{:?}", grant.permission);
            assert!(grant.package.is_none() && grant.artifact.is_none());
            assert!(
                grant.policy.is_none() && grant.token_target.is_none() && grant.token_id.is_none()
            );
        }
        for grant in &grants[3..] {
            assert!(grant.repository.is_none(), "{:?}", grant.permission);
        }
        let permissions: Vec<_> = grants.iter().map(|grant| grant.permission.as_str()).collect();
        assert_eq!(
            permissions,
            [
                "repository.read",
                "repository.write",
                "repository.delete",
                "token.read",
                "token.create",
                "token.rotate",
                "token.revoke",
            ]
        );
    }

    #[test]
    fn owner_grants_cover_every_owner_permission_with_local_source() {
        let org_id = Uuid::nil();
        let user_id = Uuid::max();
        let inputs = owner_grant_inputs(org_id, user_id);
        assert_eq!(inputs.len(), ORG_OWNER_PERMISSIONS.len());
        for (input, permission) in inputs.iter().zip(ORG_OWNER_PERMISSIONS.iter()) {
            assert_eq!(input.org_id, Some(org_id));
            assert_eq!(input.user_id, Some(user_id));
            assert_eq!(input.permission, permission.as_str());
            assert_eq!(input.source.as_deref(), Some("local"));
            assert!(input.group_id.is_none() && input.token_id.is_none());
            assert!(
                input.repository_id.is_none()
                    && input.repository_pattern.is_none()
                    && input.package_pattern.is_none()
                    && input.artifact_pattern.is_none()
                    && input.policy.is_none()
                    && input.token_target.is_none()
                    && input.target_token_id.is_none()
                    && input.granted_by_user_id.is_none()
            );
        }
        let permissions: HashSet<&str> =
            inputs.iter().map(|input| input.permission.as_str()).collect();
        // Owner set is org-scoped: repository/token keys present, system-scoped keys absent.
        assert!(permissions.contains("repository.read"));
        assert!(permissions.contains("token.revoke"));
        assert!(!permissions.contains(PermissionKey::SystemAdmin.as_str()));
        assert!(!permissions.contains(PermissionKey::UserRead.as_str()));
        assert!(!permissions.contains(PermissionKey::PermissionRead.as_str()));
    }
}
