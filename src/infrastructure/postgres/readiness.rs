//! Schema-aware PostgreSQL readiness checks.

use std::collections::BTreeMap;

use super::{MIGRATOR, PostgresStore, StoreError, schema_contract};

const REQUIRED_RELATIONS: &[&str] = &[
    "hook.blocked_requests",
    "hook.events",
    "hook.hooks",
    "hook_private.audit_log",
    "hook_private.ting_outbox",
    "hook_private.contract_versions",
    "hook_private.delivery_sequences",
    "hook_private.ip_blocks",
    "hook_private.management_idempotency",
    "hook_private.retired_endpoint_keys",
    "hook_private.accounts",
    "hook_private.account_ids",
    "hook_private.silicon_grants",
    "hook_private.silicon_allowances",
    "hook_private.accounts_events",
    "hook_private.observer_subscriptions",
    "hook_private.identity_links",
    "hook_private.accounts_uuid128_map",
    "hook_private.accounts_lookup_budget",
];

const REQUIRED_SCHEMAS: &[&str] = &["hook|USAGE", "hook_private|USAGE"];

const API_TABLE_PRIVILEGES: &[&str] = &[
    "public._sqlx_migrations|SELECT",
    "hook.hooks|SELECT",
    "hook.hooks|INSERT",
    "hook.hooks|UPDATE",
    "hook.events|SELECT",
    "hook.events|INSERT",
    "hook.blocked_requests|SELECT",
    "hook.blocked_requests|INSERT",
    "hook_private.retired_endpoint_keys|SELECT",
    "hook_private.retired_endpoint_keys|INSERT",
    "hook_private.delivery_sequences|SELECT",
    "hook_private.delivery_sequences|INSERT",
    "hook_private.delivery_sequences|UPDATE",
    "hook_private.ip_blocks|SELECT",
    "hook_private.ip_blocks|INSERT",
    "hook_private.ip_blocks|UPDATE",
    "hook_private.management_idempotency|SELECT",
    "hook_private.management_idempotency|INSERT",
    "hook_private.management_idempotency|UPDATE",
    "hook_private.management_idempotency|DELETE",
    "hook_private.audit_log|INSERT",
    "hook_private.ting_outbox|SELECT",
    "hook_private.ting_outbox|INSERT",
    "hook_private.accounts|SELECT",
    "hook_private.accounts|INSERT",
    "hook_private.accounts|UPDATE",
    "hook_private.account_ids|SELECT",
    "hook_private.account_ids|INSERT",
    "hook_private.account_ids|UPDATE",
    "hook_private.silicon_grants|SELECT",
    "hook_private.silicon_grants|INSERT",
    "hook_private.silicon_grants|UPDATE",
    "hook_private.silicon_grants|DELETE",
    "hook_private.silicon_allowances|SELECT",
    "hook_private.silicon_allowances|INSERT",
    "hook_private.silicon_allowances|UPDATE",
    "hook_private.silicon_allowances|DELETE",
    "hook_private.accounts_events|SELECT",
    "hook_private.accounts_events|INSERT",
    "hook_private.observer_subscriptions|SELECT",
    "hook_private.observer_subscriptions|INSERT",
    "hook_private.observer_subscriptions|DELETE",
    "hook_private.accounts_uuid128_map|SELECT",
    "hook_private.accounts_lookup_budget|SELECT",
    "hook_private.accounts_lookup_budget|UPDATE",
];

// Publication may advance progress, but may not rewrite an event's prepared
// body, producer key, recipient or Silicon.
const API_COLUMN_PRIVILEGES: &[&str] = &[
    "hook_private.ting_outbox|next_attempt_at|UPDATE",
    "hook_private.ting_outbox|attempts|UPDATE",
    "hook_private.ting_outbox|last_attempt_at|UPDATE",
    "hook_private.ting_outbox|last_error_code|UPDATE",
    "hook_private.ting_outbox|lease_id|UPDATE",
    "hook_private.ting_outbox|lease_until|UPDATE",
    "hook_private.ting_outbox|accepted_at|UPDATE",
    "hook_private.ting_outbox|ting_id|UPDATE",
    "hook_private.ting_outbox|silent|UPDATE",
];

const WORKER_TABLE_PRIVILEGES: &[&str] = &[
    "public._sqlx_migrations|SELECT",
    "hook.hooks|SELECT",
    "hook.hooks|DELETE",
    "hook.events|SELECT",
    "hook.events|DELETE",
    "hook.blocked_requests|SELECT",
    "hook.blocked_requests|DELETE",
    "hook_private.ip_blocks|SELECT",
    "hook_private.ip_blocks|DELETE",
    "hook_private.management_idempotency|SELECT",
    "hook_private.management_idempotency|DELETE",
    "hook_private.accounts_events|SELECT",
    "hook_private.accounts_events|DELETE",
];

/// Runtime process whose exact PostgreSQL grants must be available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeDatabaseRole {
    /// HTTP management, ingress, webhook and Ting publication process.
    Api,
    /// Retention maintenance process.
    Worker,
}

#[derive(Debug, sqlx::FromRow)]
pub(super) struct AppliedMigration {
    version: i64,
    checksum: Vec<u8>,
    success: bool,
}

impl PostgresStore {
    /// Verifies connectivity and the embedded migration contract.
    ///
    /// Readiness is deliberately stricter than a connection probe. A reachable
    /// empty, stale, checksum-divergent, partially migrated, or damaged database
    /// must not receive traffic from this build. A database that is newer is
    /// fine: during an update the old version runs next to the new one for some
    /// minutes, and migrations only add. What this build uses is still checked.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when PostgreSQL cannot be queried, or
    /// [`StoreError::SchemaNotReady`] with an operator-facing reason when the
    /// database schema is incompatible with this binary.
    pub async fn ready(&self) -> Result<(), StoreError> {
        let Some(applied) = applied_migrations(&mut *self.pool.acquire().await?).await? else {
            return Err(schema_not_ready(
                "migration metadata table is missing; run hook-server migrate (or hook-migrate)",
            ));
        };
        validate_migrations(&applied)?;

        let missing_relations = sqlx::query_scalar::<_, String>(
            "SELECT relation_name
             FROM unnest($1::text[]) AS required(relation_name)
             WHERE to_regclass(relation_name) IS NULL
             ORDER BY relation_name",
        )
        .bind(REQUIRED_RELATIONS)
        .fetch_all(&self.pool)
        .await?;
        if !missing_relations.is_empty() {
            return Err(schema_not_ready(format!(
                "required relations are missing: {}",
                missing_relations.join(", ")
            )));
        }

        schema_contract::validate(&self.pool).await?;

        Ok(())
    }

    /// Verifies both the schema contract and process-specific runtime grants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::SchemaNotReady`] when the connected role lacks a
    /// required least-privilege grant, in addition to the failures documented
    /// by [`Self::ready`].
    pub async fn ready_for(&self, role: RuntimeDatabaseRole) -> Result<(), StoreError> {
        self.ready().await?;
        ensure_privileges(
            &self.pool,
            "schema",
            REQUIRED_SCHEMAS,
            MISSING_SCHEMA_PRIVILEGES_SQL,
        )
        .await?;
        let table_privileges = match role {
            RuntimeDatabaseRole::Api => API_TABLE_PRIVILEGES,
            RuntimeDatabaseRole::Worker => WORKER_TABLE_PRIVILEGES,
        };
        ensure_privileges(
            &self.pool,
            "table",
            table_privileges,
            MISSING_TABLE_PRIVILEGES_SQL,
        )
        .await?;
        if role == RuntimeDatabaseRole::Api {
            ensure_privileges(
                &self.pool,
                "column",
                API_COLUMN_PRIVILEGES,
                MISSING_COLUMN_PRIVILEGES_SQL,
            )
            .await?;
        }
        ensure_privileges(
            &self.pool,
            "function",
            &[
                "hook_private.environment_id()|EXECUTE",
                "hook_private.environment_is_available()|EXECUTE",
                "hook_private.contract_status(text,boolean)|EXECUTE",
            ],
            MISSING_FUNCTION_PRIVILEGES_SQL,
        )
        .await?;
        Ok(())
    }
}

impl PostgresStore {
    /// Explains why the connected login is too powerful to serve requests, or
    /// returns `None` for a plain login.
    ///
    /// PostgreSQL skips the row rules without a message for a superuser and for
    /// `BYPASSRLS`, and the owner of a table can change its rules and grants.
    ///
    /// # Errors
    ///
    /// Returns a PostgreSQL failure.
    pub async fn excess_login_rights(&self) -> Result<Option<String>, StoreError> {
        let rights = self.login_rights().await?;
        Ok(rights.describe(true))
    }

    /// The same for the login that migrates, which has to own the tables.
    ///
    /// # Errors
    ///
    /// Returns a PostgreSQL failure.
    pub async fn excess_migrator_rights(&self) -> Result<Option<String>, StoreError> {
        let rights = self.login_rights().await?;
        Ok(rights.describe(false))
    }

    async fn login_rights(&self) -> Result<LoginRights, StoreError> {
        Ok(sqlx::query_as(
            "SELECT current_user::text AS login,
                    EXISTS (SELECT FROM pg_catalog.pg_roles
                            WHERE rolsuper AND pg_has_role(current_user, oid, 'MEMBER'))
                        AS superuser,
                    EXISTS (SELECT FROM pg_catalog.pg_roles
                            WHERE rolbypassrls AND pg_has_role(current_user, oid, 'MEMBER'))
                        AS bypasses,
                    EXISTS (SELECT FROM pg_catalog.pg_class AS object
                            JOIN pg_catalog.pg_namespace AS place ON place.oid = object.relnamespace
                            WHERE place.nspname IN ('hook', 'hook_private', 'hook_control')
                              AND pg_has_role(current_user, object.relowner, 'MEMBER'))
                        AS owns",
        )
        .fetch_one(&self.pool)
        .await?)
    }
}

#[derive(sqlx::FromRow)]
struct LoginRights {
    login: String,
    superuser: bool,
    bypasses: bool,
    owns: bool,
}

impl LoginRights {
    fn describe(&self, may_not_own: bool) -> Option<String> {
        let mut reasons = Vec::new();
        if self.superuser {
            reasons.push("is a superuser");
        }
        if self.bypasses {
            reasons.push("may skip the row rules (BYPASSRLS)");
        }
        if self.owns && may_not_own {
            reasons.push("owns Hook's tables");
        }
        (!reasons.is_empty())
            .then(|| format!("the database login {} {}", self.login, reasons.join(", ")))
    }
}

/// Reads the migration history, or `None` when nothing was ever migrated.
pub(super) async fn applied_migrations(
    connection: &mut sqlx::PgConnection,
) -> Result<Option<Vec<AppliedMigration>>, StoreError> {
    let table =
        sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass('_sqlx_migrations')::text")
            .fetch_one(&mut *connection)
            .await?;
    if table.is_none() {
        return Ok(None);
    }
    Ok(Some(
        sqlx::query_as::<_, AppliedMigration>(
            "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(connection)
        .await?,
    ))
}

/// Whether a version newer than this build has migrated the database.
pub(super) fn has_newer(applied: &[AppliedMigration]) -> bool {
    let newest = MIGRATOR.iter().map(|migration| migration.version).max();
    applied
        .iter()
        .any(|migration| Some(migration.version) > newest)
}

const MISSING_FUNCTION_PRIVILEGES_SQL: &str = "
    WITH required(descriptor) AS (SELECT unnest($1::text[]))
    SELECT descriptor FROM required WHERE NOT has_function_privilege(current_user, split_part(descriptor, '|', 1), split_part(descriptor, '|', 2)) ORDER BY descriptor
";

const MISSING_SCHEMA_PRIVILEGES_SQL: &str = "
    WITH required(descriptor) AS (SELECT unnest($1::text[]))
    SELECT descriptor
    FROM required
    WHERE NOT has_schema_privilege(
        current_user,
        split_part(descriptor, '|', 1),
        split_part(descriptor, '|', 2)
    )
    ORDER BY descriptor
";

const MISSING_TABLE_PRIVILEGES_SQL: &str = "
    WITH required(descriptor) AS (SELECT unnest($1::text[]))
    SELECT descriptor
    FROM required
    WHERE NOT has_table_privilege(
        current_user,
        split_part(descriptor, '|', 1),
        split_part(descriptor, '|', 2)
    )
    ORDER BY descriptor
";

const MISSING_COLUMN_PRIVILEGES_SQL: &str = "
    WITH required(descriptor) AS (SELECT unnest($1::text[]))
    SELECT descriptor
    FROM required
    WHERE NOT has_column_privilege(
        current_user,
        split_part(descriptor, '|', 1),
        split_part(descriptor, '|', 2),
        split_part(descriptor, '|', 3)
    )
    ORDER BY descriptor
";

async fn ensure_privileges(
    pool: &sqlx::PgPool,
    object_kind: &'static str,
    required: &[&str],
    query: &'static str,
) -> Result<(), StoreError> {
    let missing = sqlx::query_scalar::<_, String>(query)
        .bind(required)
        .fetch_all(pool)
        .await?;
    if missing.is_empty() {
        return Ok(());
    }
    Err(schema_not_ready(format!(
        "database role lacks required {object_kind} privileges: {}",
        missing.join(", ")
    )))
}

pub(super) fn validate_migrations(applied: &[AppliedMigration]) -> Result<(), StoreError> {
    let expected = MIGRATOR
        .iter()
        .filter(|migration| migration.migration_type.is_up_migration())
        .map(|migration| (migration.version, migration))
        .collect::<BTreeMap<_, _>>();

    if expected.is_empty() {
        return Err(schema_not_ready(
            "this binary contains no migration contract",
        ));
    }

    let newest = expected.keys().next_back().copied();
    for migration in applied {
        if !migration.success {
            return Err(schema_not_ready(format!(
                "migration version {} is partially applied",
                migration.version
            )));
        }
        if Some(migration.version) > newest {
            // Applied by a newer version of Hook that runs, or ran, next to this one.
            continue;
        }
        let Some(expected_migration) = expected.get(&migration.version) else {
            return Err(schema_not_ready(format!(
                "database migration version {} is unknown to this build",
                migration.version
            )));
        };
        if migration.checksum.as_slice() != expected_migration.checksum.as_ref() {
            return Err(schema_not_ready(format!(
                "migration version {} checksum differs from this build",
                migration.version
            )));
        }
    }

    let missing_versions = expected
        .keys()
        .filter(|version| {
            !applied
                .iter()
                .any(|migration| migration.version == **version)
        })
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if !missing_versions.is_empty() {
        return Err(schema_not_ready(format!(
            "pending migration versions: {}; run hook-server migrate (or hook-migrate)",
            missing_versions.join(", ")
        )));
    }

    Ok(())
}

fn schema_not_ready(reason: impl Into<String>) -> StoreError {
    StoreError::SchemaNotReady {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{AppliedMigration, MIGRATOR, StoreError, has_newer, validate_migrations};

    fn expected_migrations() -> Vec<AppliedMigration> {
        MIGRATOR
            .iter()
            .map(|migration| AppliedMigration {
                version: migration.version,
                checksum: migration.checksum.to_vec(),
                success: true,
            })
            .collect()
    }

    #[test]
    fn exact_embedded_migration_is_ready() {
        assert!(validate_migrations(&expected_migrations()).is_ok());
    }

    #[test]
    fn a_newer_version_next_to_this_one_does_not_stop_it() {
        let mut applied = expected_migrations();
        assert!(!has_newer(&applied));
        applied.push(AppliedMigration {
            version: i64::MAX,
            checksum: vec![1],
            success: true,
        });
        assert!(has_newer(&applied));
        assert!(validate_migrations(&applied).is_ok());
    }

    #[test]
    fn stale_unknown_failed_and_changed_migrations_are_rejected() {
        assert!(matches!(
            validate_migrations(&[]),
            Err(StoreError::SchemaNotReady { .. })
        ));

        // A gap in what this build knows is never fine, whatever came later.
        let mut gap = expected_migrations();
        gap[0].version = i64::MAX;
        assert!(validate_migrations(&gap).is_err());

        let mut unknown = expected_migrations();
        unknown.push(AppliedMigration {
            version: 0,
            checksum: vec![1],
            success: true,
        });
        assert!(validate_migrations(&unknown).is_err());

        let mut failed_newer = expected_migrations();
        failed_newer.push(AppliedMigration {
            version: i64::MAX,
            checksum: vec![1],
            success: false,
        });
        assert!(validate_migrations(&failed_newer).is_err());

        let mut failed = expected_migrations();
        failed[0].success = false;
        assert!(validate_migrations(&failed).is_err());

        let mut changed = expected_migrations();
        changed[0].checksum.fill(0);
        assert!(validate_migrations(&changed).is_err());
    }
}
