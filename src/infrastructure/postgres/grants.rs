//! Applies migrations and the runtime grants the way `hook-server migrate` does.
//!
//! `deploy/postgres/grant-runtime.sql` stays the only place where the grants are
//! written down. An operator can run it with `psql`; this module runs the same
//! SQL without `psql`, which a small image does not have.

use sqlx::{AssertSqlSafe, PgConnection, PgPool};

use super::{MIGRATOR, StoreError, readiness};
use crate::config::RuntimeRoleNames;

const MANIFEST: &str = include_str!("../../../deploy/postgres/grant-runtime.sql");
/// The part between these two lines is plain SQL; the rest is for `psql`.
const START: &str = "-- hook-server: start of the plain SQL";
const END: &str = "-- hook-server: end of the plain SQL";

/// What one `hook-server migrate` did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationOutcome {
    /// Every migration of this build is applied and the grants match its manifest.
    Applied,
    /// The database already has migrations newer than this build. It fits this
    /// build, and nothing was changed: this build's manifest does not know what
    /// the newer version, whose copies may be running, needs.
    NewerDatabase,
}

/// Applies the pending migrations, then the runtime grants.
///
/// Safe to repeat, and safe to run twice at the same moment.
///
/// # Errors
///
/// Returns an error when a migration fails, a role is missing, or the database
/// is newer than this build and does not fit it.
pub async fn migrate_and_grant(
    pool: &PgPool,
    roles: &RuntimeRoleNames,
) -> Result<MigrationOutcome, StoreError> {
    if newer_than_this_build(&mut *pool.acquire().await?).await? {
        return Ok(MigrationOutcome::NewerDatabase);
    }
    MIGRATOR.run(pool).await?;
    let mut transaction = pool.begin().await?;
    ensure_roles(&mut transaction, roles).await?;
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut *transaction)
        .await?;
    let sql = manifest_sql(roles, &database)?;
    // Every name in the text went through `quote_identifier`. One transaction, so
    // running copies never see a moment without their grants.
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(&mut *transaction)
        .await?;
    // The manifest waits for its turn first, so a newer version that migrated
    // meanwhile is visible here.
    if newer_than_this_build(&mut transaction).await? {
        transaction.rollback().await?;
        return Ok(MigrationOutcome::NewerDatabase);
    }
    transaction.commit().await?;
    Ok(MigrationOutcome::Applied)
}

async fn newer_than_this_build(connection: &mut PgConnection) -> Result<bool, StoreError> {
    let Some(applied) = readiness::applied_migrations(connection).await? else {
        return Ok(false);
    };
    if !readiness::has_newer(&applied) {
        return Ok(false);
    }
    readiness::validate_migrations(&applied)?;
    Ok(true)
}

async fn ensure_roles(
    connection: &mut PgConnection,
    roles: &RuntimeRoleNames,
) -> Result<(), StoreError> {
    if roles.api == roles.worker {
        return Err(StoreError::InvalidArgument {
            field: "database roles",
            reason: "the API and the worker need two different logins",
        });
    }
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM unnest($1::text[]) AS required(name)
         WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = required.name)",
    )
    .bind(vec![roles.api.clone(), roles.worker.clone()])
    .fetch_all(&mut *connection)
    .await?;
    if !missing.is_empty() {
        return Err(StoreError::SchemaNotReady {
            reason: format!(
                "these database logins do not exist, so they cannot receive their grants: {}",
                missing.join(", ")
            ),
        });
    }
    let migrator: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(connection)
        .await?;
    if migrator == roles.api || migrator == roles.worker {
        return Err(StoreError::InvalidArgument {
            field: "HOOK_MIGRATOR_DATABASE_URL",
            reason: "must not be the login of the API or the worker, which own nothing",
        });
    }
    Ok(())
}

/// The manifest's plain SQL with its three `psql` names filled in.
fn manifest_sql(roles: &RuntimeRoleNames, database: &str) -> Result<String, StoreError> {
    let damaged = |reason: &str| StoreError::CorruptData {
        entity: "grant manifest",
        reason: reason.to_owned(),
    };
    let (_, rest) = MANIFEST
        .split_once(START)
        .ok_or_else(|| damaged("its start line is missing"))?;
    let (sql, _) = rest
        .split_once(END)
        .ok_or_else(|| damaged("its end line is missing"))?;
    if sql.contains('\\') || sql.contains(":'") {
        return Err(damaged(
            "the plain SQL part holds something only psql knows",
        ));
    }
    let mut filled = String::with_capacity(sql.len() * 2);
    let mut rest = sql;
    while let Some((before, after)) = rest.split_once(":\"") {
        let (name, after) = after
            .split_once('"')
            .ok_or_else(|| damaged("a name is not closed"))?;
        filled.push_str(before);
        filled.push_str(&quote_identifier(match name {
            "api_role" => &roles.api,
            "worker_role" => &roles.worker,
            "DBNAME" => database,
            _ => return Err(damaged("it uses a name this build does not know")),
        }));
        rest = after;
    }
    filled.push_str(rest);
    Ok(filled)
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::{RuntimeRoleNames, manifest_sql};

    #[test]
    fn names_are_quoted_and_every_grant_is_kept() -> Result<(), Box<dyn std::error::Error>> {
        let roles = RuntimeRoleNames {
            api: "api\"; DROP TABLE hook.hooks; --:\"worker_role\"".to_owned(),
            worker: "Worker".to_owned(),
        };
        let sql = manifest_sql(&roles, "hook db")?;
        assert!(sql.contains("ON DATABASE \"hook db\""));
        assert!(sql.contains("\"api\"\"; DROP TABLE hook.hooks; --:\"\"worker_role\"\"\""));
        assert!(sql.contains("GRANT SELECT, DELETE ON TABLE hook_private.ip_blocks TO \"Worker\""));
        assert!(sql.contains("REVOKE ALL PRIVILEGES ON SCHEMA"));
        assert!(sql.contains("hook_private.accounts_lookup_budget"));
        Ok(())
    }
}
