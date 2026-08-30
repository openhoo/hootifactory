//! DATABASE_URL-gated integration tests for the auth crate's session/token
//! lifecycle. Silently skipped when `DATABASE_URL` is unset (contract §6:
//! DB-dependent behavior lives behind the gate; orchestrator runs them with
//! a live Postgres).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use auth::{
    authenticate_user_password, create_api_token, create_session, get_token_grants,
    resolve_session, resolve_token, revoke_session, revoke_sessions_for_user, revoke_token,
    rotate_token, set_user_active,
};
use types::{PermissionKey, Principal, ResourceRef, ResourceType, TokenGrant};

fn db_url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|url| !url.is_empty())
}

async fn connect() -> Option<(db::Db, uuid::Uuid)> {
    let url = db_url()?;
    let cfg = config_test_database_config(&url);
    let database = db::Db::connect(&cfg).await.ok()?;
    // Best-effort schema bring-up for ad-hoc databases.
    let _ = database.run_migrations().await;
    let marker = format!("auth-it-{}", short_uuid());
    let org = org_for_tests(&database, &marker).await;
    Some((database, org))
}

fn config_test_database_config(url: &str) -> config::DatabaseConfig {
    config::DatabaseConfig {
        url: url.to_owned(),
        pool_max: 5,
        idle_timeout_seconds: 30,
        max_lifetime_seconds: 300,
        connection_timeout_seconds: 10,
        statement_timeout_ms: 15_000,
        idle_in_transaction_session_timeout_ms: 15_000,
    }
}

fn short_uuid() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_owned()
}

async fn org_for_tests(database: &db::Db, slug: &str) -> uuid::Uuid {
    let existing: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT id FROM organizations WHERE slug = $1")
            .bind(slug)
            .fetch_optional(database.pool())
            .await
            .unwrap_or(None);
    if let Some((id,)) = existing {
        return id;
    }
    let (id,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO organizations (slug, display_name) VALUES ($1,$2) RETURNING id",
    )
    .bind(slug)
    .bind(slug)
    .fetch_one(database.pool())
    .await
    .unwrap();
    id
}

async fn test_user(database: &db::Db, email: &str, password: &str) -> db::UserRow {
    let (local, domain) = email.split_once('@').unwrap_or((email, "example.test"));
    let unique_email = format!("{local}-{}@{domain}", short_uuid());
    auth::create_local_user(
        database,
        &auth::CreateLocalUserInput {
            username: format!("it-{}", short_uuid()),
            email: unique_email,
            password: password.to_owned(),
            display_name: None,
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn session_lifecycle_roundtrip() {
    let Some((database, _org)) = connect().await else { return };
    let user = test_user(&database, "session-lifecycle@example.test", "pw-session").await;

    let created = create_session(
        &database,
        user.id,
        auth::CreateSessionOptions { ttl_seconds: None, ip: None, user_agent: None },
    )
    .await
    .unwrap();
    let resolved = resolve_session(&database, &created.secret).await.unwrap();
    assert_eq!(resolved.map(|s| s.user_id), Some(user.id));

    revoke_session(&database, &created.secret).await.unwrap();
    assert!(resolve_session(&database, &created.secret).await.unwrap().is_none());

    // Re-create and revoke all sessions of the user.
    let second = create_session(&database, user.id, Default::default()).await.unwrap();
    revoke_sessions_for_user(&database, user.id).await.unwrap();
    assert!(resolve_session(&database, &second.secret).await.unwrap().is_none());
}

#[tokio::test]
async fn token_lifecycle_create_resolve_rotate_revoke() {
    let Some((database, org)) = connect().await else { return };
    let owner = test_user(&database, "token-owner@example.test", "pw-token").await;

    let grants = vec![TokenGrant {
        permission: PermissionKey::RepositoryRead,
        repository: Some("acme/*".to_owned()),
        package: None,
        artifact: None,
        policy: None,
        token_target: None,
        token_id: None,
    }];
    let (token_row, secret) = create_api_token(
        &database,
        &auth::CreateTokenInput {
            org_id: org,
            owner_user_id: Some(owner.id),
            name: "integration".to_owned(),
            token_type: None,
            grants: grants.clone(),
            expires_at: None,
        },
    )
    .await
    .unwrap();

    // Stored grants are canonical-sorted and round-trip.
    let stored = get_token_grants(&database, token_row.id).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0], grants[0]);

    // system.admin is rejected.
    assert!(
        create_api_token(
            &database,
            &auth::CreateTokenInput {
                org_id: org,
                owner_user_id: Some(owner.id),
                name: "bad".to_owned(),
                token_type: None,
                grants: vec![TokenGrant {
                    permission: PermissionKey::SystemAdmin,
                    repository: None,
                    package: None,
                    artifact: None,
                    policy: None,
                    token_target: None,
                    token_id: None,
                }],
                expires_at: None,
            },
        )
        .await
        .is_err()
    );

    // Resolve to a token principal.
    let principal = resolve_token(&database, &secret).await.unwrap().expect("valid token resolves");
    let Principal::Token(token_principal) = &principal else {
        panic!("expected token principal");
    };
    assert_eq!(token_principal.org_id, org.to_string());

    // Rotation invalidates the old secret.
    let (_rotated_row, new_secret) =
        rotate_token(&database, token_row.id, auth::TokenActor::default()).await.unwrap().unwrap();
    assert!(resolve_token(&database, &secret).await.unwrap().is_none());
    assert!(resolve_token(&database, &new_secret).await.unwrap().is_some());

    // Revocation invalidates the rotated secret.
    revoke_token(&database, token_row.id, auth::TokenActor::default(), Some("done")).await.unwrap();
    assert!(resolve_token(&database, &new_secret).await.unwrap().is_none());

    // Owner deactivation revokes their remaining tokens.
    let (_, other_secret) = create_api_token(
        &database,
        &auth::CreateTokenInput {
            org_id: org,
            owner_user_id: Some(owner.id),
            name: "second".to_owned(),
            token_type: None,
            grants: vec![],
            expires_at: None,
        },
    )
    .await
    .unwrap();
    set_user_active(&database, owner.id, false).await.unwrap().unwrap();
    assert!(resolve_token(&database, &other_secret).await.unwrap().is_none());
}

#[tokio::test]
async fn password_authentication_and_timing_equalizer() {
    let Some((database, _org)) = connect().await else { return };
    let user = test_user(&database, "password-auth@example.test", "correct-horse").await;

    match authenticate_user_password(&database, &user.username, "correct-horse").await.unwrap() {
        Some(Principal::User { user_id, .. }) => assert_eq!(user_id, user.id),
        other => panic!("expected authenticated user principal, got {other:?}"),
    }
    assert!(
        authenticate_user_password(&database, &user.username, "wrong").await.unwrap().is_none()
    );
    // Unknown username fails without erroring (dummy verify path).
    assert!(
        authenticate_user_password(&database, "no-such-user-xyz", "whatever")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn authorize_uses_direct_and_group_grants() {
    let Some((database, org)) = connect().await else { return };
    let user = test_user(&database, "authorize@example.test", "pw-authorize").await;

    sqlx::query("INSERT INTO memberships (org_id, user_id) VALUES ($1,$2)")
        .bind(org)
        .bind(user.id)
        .execute(database.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO permission_grants (org_id, user_id, permission, repository_pattern) \
         VALUES ($1,$2,'repository.write','acme/*')",
    )
    .bind(org)
    .bind(user.id)
    .execute(database.pool())
    .await
    .unwrap();

    let principal = Principal::User { user_id: user.id, username: user.username.clone() };
    let resource = ResourceRef {
        r#type: ResourceType::Repository,
        org_id: Some(org.to_string()),
        repository_name: Some("acme/app".to_owned()),
        ..ResourceRef::system()
    };
    let decision =
        auth::authorize(&database, &principal, types::Action::Write, &resource).await.unwrap();
    assert!(decision.allowed);

    let denied =
        auth::authorize(&database, &principal, types::Action::Delete, &resource).await.unwrap();
    assert!(!denied.allowed);
}
