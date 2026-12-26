//! What must hold while several copies of Hook use one PostgreSQL: updates in
//! which two versions run side by side, three separate database logins, and one
//! shared count of Accounts lookups.

mod support;

use anyhow::{Context as _, Result};
use silicon_hook::{
    config::RuntimeRoleNames,
    health::{LoginRule, NotReady, Readiness},
    infrastructure::postgres::{
        MigrationOutcome, PostgresStore, RuntimeDatabaseRole, StoreError, migrate,
        migrate_and_grant,
    },
};
use sqlx::PgPool;
use support::postgres::{RuntimeRoles, TestDatabase};

/// Every right the two runtime logins hold on Hook's objects, as sorted text.
async fn rights(pool: &PgPool, roles: &RuntimeRoleNames) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "WITH held AS (
             SELECT 'schema ' || nspname AS object, (aclexplode(nspacl)).* FROM pg_namespace
             UNION ALL
             SELECT 'table ' || oid::regclass, (aclexplode(relacl)).* FROM pg_class
             UNION ALL
             SELECT 'column ' || attrelid::regclass || '.' || attname, (aclexplode(attacl)).*
             FROM pg_attribute
             UNION ALL
             SELECT 'function ' || oid::regprocedure, (aclexplode(proacl)).* FROM pg_proc
             UNION ALL
             SELECT 'database', (aclexplode(datacl)).* FROM pg_database
             WHERE datname = current_database())
         SELECT object || ' ' || privilege_type || ' ' ||
                CASE grantee::regrole::text WHEN $1 THEN 'api' ELSE 'worker' END
         FROM held WHERE grantee <> 0 AND grantee::regrole::text IN ($1, $2)
         ORDER BY 1",
    )
    .bind(&roles.api)
    .bind(&roles.worker)
    .fetch_all(pool)
    .await?)
}

async fn record_migration(pool: &PgPool, version: i64, success: bool) -> Result<()> {
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES ($1, 'from a newer version', $2, '\\x01', 1)",
    )
    .bind(version)
    .bind(success)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_copy_stays_ready_while_a_newer_version_adds_to_the_database() -> Result<()> {
    let Some(mut database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let owner = database.connect(2).await?;
    migrate(&owner).await?;
    let logins = database.runtime_roles().await?;
    let api = PostgresStore::new(TestDatabase::connect_as(&logins.api, 2).await?);
    let worker = PostgresStore::new(TestDatabase::connect_as(&logins.worker, 2).await?);

    sqlx::raw_sql(
        "CREATE TABLE hook_private.from_a_newer_version (id uuid PRIMARY KEY);
         ALTER TABLE hook.hooks ADD COLUMN from_a_newer_version text;
         CREATE INDEX hooks_from_a_newer_version ON hook.hooks (from_a_newer_version);",
    )
    .execute(&owner)
    .await?;
    record_migration(&owner, 9_000, true).await?;
    api.ready_for(RuntimeDatabaseRole::Api).await?;
    worker.ready_for(RuntimeDatabaseRole::Worker).await?;

    // Going back to this version runs its `migrate` against the newer database:
    // it must change nothing, or the copies of the newer version lose rights.
    let roles = roles_of(&logins)?;
    let before = rights(&owner, &roles).await?;
    assert_eq!(
        migrate_and_grant(&owner, &roles).await?,
        MigrationOutcome::NewerDatabase
    );
    assert_eq!(rights(&owner, &roles).await?, before);

    record_migration(&owner, 9_001, false).await?;
    assert!(matches!(
        api.ready_for(RuntimeDatabaseRole::Api).await,
        Err(StoreError::SchemaNotReady { ref reason }) if reason.contains("9001 is partially applied")
    ));
    assert!(migrate_and_grant(&owner, &roles).await.is_err());
    Ok(())
}

fn roles_of(logins: &RuntimeRoles) -> Result<RuntimeRoleNames> {
    let name = |url: &str| -> Result<String> { Ok(url::Url::parse(url)?.username().to_owned()) };
    Ok(RuntimeRoleNames {
        api: name(&logins.api)?,
        worker: name(&logins.worker)?,
    })
}

#[tokio::test]
async fn migrate_gives_the_same_rights_as_the_manifest_run_with_psql() -> Result<()> {
    let Some(mut database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let owner = database.connect(4).await?;
    migrate(&owner).await?;
    // The harness applies the manifest with the real `psql`.
    let logins = database.runtime_roles().await?;
    let roles = roles_of(&logins)?;
    let by_psql = rights(&owner, &roles).await?;
    assert!(by_psql.len() > 60, "{by_psql:?}");

    // Anything beyond the manifest is taken away again, column rights included.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT DELETE ON hook.events TO {api};
         GRANT UPDATE (request_body) ON hook_private.ting_outbox TO {api};
         GRANT SELECT ON hook_private.ting_outbox TO {worker};
         REVOKE SELECT ON hook.hooks FROM {api};",
        api = roles.api,
        worker = roles.worker
    )))
    .execute(&owner)
    .await?;
    assert_ne!(rights(&owner, &roles).await?, by_psql);

    // Two runs at once, as when two deploys overlap, and one more after them.
    let (first, second) = tokio::join!(
        migrate_and_grant(&owner, &roles),
        migrate_and_grant(&owner, &roles)
    );
    assert_eq!(first?, MigrationOutcome::Applied);
    assert_eq!(second?, MigrationOutcome::Applied);
    assert_eq!(
        migrate_and_grant(&owner, &roles).await?,
        MigrationOutcome::Applied
    );
    assert_eq!(rights(&owner, &roles).await?, by_psql);

    let missing = RuntimeRoleNames {
        api: roles.api.clone(),
        worker: "hook_nobody".to_owned(),
    };
    let refused = migrate_and_grant(&owner, &missing).await;
    assert!(
        matches!(refused, Err(StoreError::SchemaNotReady { ref reason }) if reason.contains("hook_nobody")),
        "{refused:?}"
    );
    assert_eq!(rights(&owner, &roles).await?, by_psql, "nothing half done");
    Ok(())
}

#[tokio::test]
async fn a_copy_with_the_wrong_login_never_becomes_ready() -> Result<()> {
    let Some(mut database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let owner = database.connect(2).await?;
    migrate(&owner).await?;
    let logins = database.runtime_roles().await?;
    let store = |pool: PgPool| PostgresStore::new(pool);
    let api = store(TestDatabase::connect_as(&logins.api, 2).await?);
    let worker = store(TestDatabase::connect_as(&logins.worker, 2).await?);
    let ready = |store: &PostgresStore, role| {
        let readiness = Readiness::new(store.clone(), role, LoginRule::Refuse);
        async move { readiness.check().await }
    };

    ready(&api, RuntimeDatabaseRole::Api)
        .await
        .map_err(|reason| anyhow::anyhow!("{reason}"))?;
    ready(&worker, RuntimeDatabaseRole::Worker)
        .await
        .map_err(|reason| anyhow::anyhow!("{reason}"))?;

    // The two logins swapped.
    for (store, role) in [
        (&worker, RuntimeDatabaseRole::Api),
        (&api, RuntimeDatabaseRole::Worker),
    ] {
        let refused = ready(store, role).await;
        assert!(
            matches!(refused, Err(NotReady::Database(StoreError::SchemaNotReady { ref reason }))
                if reason.contains("lacks required table privileges")),
            "{refused:?}"
        );
    }
    // The administrator of the test server is a superuser and owns everything.
    let refused = ready(&store(owner.clone()), RuntimeDatabaseRole::Api).await;
    let reason = refused.err().context("a superuser must be refused")?;
    assert!(matches!(reason, NotReady::Login(_)), "{reason:?}");
    let text = reason.to_string();
    assert!(text.contains("is a superuser"), "{text}");
    assert!(text.contains("owns Hook's tables"), "{text}");
    // Development uses one login for everything and only hears about it.
    let lenient = Readiness::new(store(owner), RuntimeDatabaseRole::Api, LoginRule::Warn);
    assert!(lenient.check().await.is_ok());
    lenient.stop();
    assert!(matches!(lenient.check().await, Err(NotReady::Stopping)));
    Ok(())
}

#[tokio::test]
async fn all_copies_share_one_count_of_account_lookups() -> Result<()> {
    let Some(mut database) = TestDatabase::create().await? else {
        return Ok(());
    };
    let owner = database.connect(2).await?;
    migrate(&owner).await?;
    let logins = database.runtime_roles().await?;
    let first = PostgresStore::new(TestDatabase::connect_as(&logins.api, 5).await?);
    let second = PostgresStore::new(TestDatabase::connect_as(&logins.api, 5).await?);

    let mut lookups = tokio::task::JoinSet::new();
    for number in 0..60 {
        let store = if number % 2 == 0 { &first } else { &second }.clone();
        lookups.spawn(async move { store.spend_lookup(25).await.map(|permit| permit.is_some()) });
    }
    let mut allowed = 0;
    while let Some(result) = lookups.join_next().await {
        allowed += usize::from(result??);
    }
    assert_eq!(allowed, 25, "both copies together, not each");
    assert!(first.spend_lookup(25).await?.is_none());

    // The next minute starts a new count.
    sqlx::query(
        "UPDATE hook_private.accounts_lookup_budget
         SET window_started_at = window_started_at - INTERVAL '61 seconds'",
    )
    .execute(&owner)
    .await?;
    assert!(second.spend_lookup(25).await?.is_some());
    let used: i32 = sqlx::query_scalar("SELECT used FROM hook_private.accounts_lookup_budget")
        .fetch_one(&owner)
        .await?;
    assert_eq!(used, 1);

    // Without the count there is no lookup.
    sqlx::query("DROP TABLE hook_private.accounts_lookup_budget")
        .execute(&owner)
        .await?;
    assert!(first.spend_lookup(25).await.is_err());
    Ok(())
}
