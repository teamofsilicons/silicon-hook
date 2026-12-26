# PostgreSQL runtime privileges

Last updated: 2026-12-26

The migrator login owns schema changes. The API and worker must use distinct
non-owner login roles. Create those logins through the platform secret manager.
A plain login that owns the database is enough for the migrator; none of the
three may be a superuser or have `BYPASSRLS`.

`hook-server migrate` runs the migrations and then this manifest, so nothing else
is needed. It takes the names of the two logins from `HOOK_API_DATABASE_ROLE` and
`HOOK_WORKER_DATABASE_ROLE` (default `silicon_hook_api` and `silicon_hook_worker`).
The program contains the file `grant-runtime.sql` and runs the plain SQL between
its two `hook-server` lines, so the grants are written down only once.

The older `hook-migrate` runs only the migrations. Apply the manifest afterwards
as the schema owner:

```bash
psql "$HOOK_MIGRATOR_DATABASE_URL" \
  --set=api_role=silicon_hook_api \
  --set=worker_role=silicon_hook_worker \
  --file=deploy/postgres/grant-runtime.sql
```

Both ways fail when either role is absent or the role names are equal. In one
transaction they first remove existing table privileges and then grant only the
current process requirements, so running processes never notice:

| Object | API | Worker |
|---|---|---|
| `_sqlx_migrations` | `SELECT` for readiness | `SELECT` for startup readiness |
| `hook.hooks` | `SELECT, INSERT, UPDATE` | `SELECT, DELETE` for expired-recovery purge |
| `hook.events` | `SELECT, INSERT` | `SELECT, DELETE` for 14-day retention |
| `hook.blocked_requests` | `SELECT, INSERT` | `SELECT, DELETE` for 14-day retention |
| retired endpoint keys | `SELECT, INSERT` | none |
| delivery sequences | `SELECT, INSERT, UPDATE` | none |
| address blocks | `SELECT, INSERT, UPDATE` | `SELECT, DELETE` for stale-block cleanup |
| management idempotency | `SELECT, INSERT, UPDATE, DELETE` | `SELECT, DELETE` |
| audit log | `INSERT` | none |
| accounts, account ids | `SELECT, INSERT, UPDATE` | none |
| grants, allow-lists | `SELECT, INSERT, UPDATE, DELETE` | none |
| Accounts webhook dedupe | `SELECT, INSERT` | `SELECT, DELETE` after 30 days |
| observer subscriptions | `SELECT, INSERT, DELETE` | none |
| shared count of Accounts lookups | `SELECT, UPDATE` | none |
| ledger of the 128-bit uuids | `SELECT` | none |
| Ting outbox | `SELECT, INSERT`, progress columns only | none |
| telemetry events (unused) | `INSERT` | `SELECT, DELETE`, `UPDATE (exported_at)` |

Tables kept from Hook before 1.0 (`hook_control.*` of the test environments,
publisher credentials, delegated Ting grants, the earlier observer bindings,
delivery cursors) still hold their data but no runtime role can read them; the
manifest revokes everything on them. `hook_private.identity_links` is written
only by the migrator's `link-identities` command. Hook records no telemetry:
since 1.1.0 no process uses `hook_private.telemetry_events`, and its grants stay
only so a 1.0.0 build still passes readiness after a rollback.

Reapply this manifest after every migration. New tables receive no runtime
access by default, forcing each migration review to update this matrix
deliberately. An older `hook-server migrate` leaves the grants of a newer database
alone. Docker Compose uses the same manifest with development-only
roles and passwords; those values are not suitable for any shared environment.
`/readyz` and worker startup separately probe this matrix, so a missing grant
fails before the process advertises readiness or starts consuming work. In
production `hook-server` also refuses a login that is a superuser, has
`BYPASSRLS` or owns the tables.
