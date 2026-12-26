# Hook's backend

Last updated: 2026-12-26

## What this is

The server behind Hook: one Rust crate, `silicon-hook`, that builds four programs.

| Program | What it does |
| --- | --- |
| `hook-api` | Receives webhooks, serves the API, and sends accepted events to Ting. |
| `hook-worker` | Deletes what is past its keeping time. |
| `hook-migrate` | Creates and updates the database tables. `link-identities` links pre-1.0 identities. |
| `hook-contract` | For operators: shows or changes the state of an API version. |

Companies such as GitHub call the webhook URLs. The `hook` CLI, the web console and other
people's interfaces call the API. [openapi.yaml](../openapi.yaml) describes every address,
and the server also serves it at `/api/openapi.yaml`.

## How it works

**A webhook arrives** at `/silicon/{silicon}/{key}`:

1. `api/routes.rs` sends it to `receive` in `api/handlers.rs`, which works out the sender's
   IP address (`api/extractors.rs`).
2. `application/ingress.rs` finds the hook by its key and refuses senders that are blocked.
3. `domain/signature/` rebuilds the bytes the company signed and checks the signature, unless
   the hook accepts unsigned requests.
4. A good request is saved in `hook.events`. A bad one goes to `hook.blocked_requests`, and
   its sender gets a strike. Twenty strikes on one hook block that sender for a day.
5. If delivery is on, the same database transaction also queues a message for Ting.
   `delivery/publisher.rs` sends the queue and tries again until Ting confirms.

**Somebody calls the API** at `/api/v3/...`:

1. `api/auth.rs` reads the access token. `infrastructure/accounts.rs` checks its signature
   and asks Silicon Accounts whether it is still active.
2. `application/access.rs` decides whether the caller may open that Silicon's hooks: the
   Silicon itself, its custodian, or an account with a `view` or `manage` grant.
3. `application/hooks.rs`, `history.rs` and `sharing.rs` do the work. The SQL is in
   `infrastructure/postgres/`.

**Silicon Accounts reports a change** at `/webhook`: `application/accounts_events.rs` applies
new ids, new custodians, sign-outs and deleted accounts.

Other addresses: `/healthz` (running), `/readyz` (database, permissions and delivery),
`/api/version` and `/api/contracts` (API versions).

The folders depend on each other in one direction: `domain` (rules, no network or database),
`application` (the steps), `infrastructure` (PostgreSQL, Accounts, Ting), `api` and `worker`.

## Run and test

You need Rust 1.98 and PostgreSQL 16. Copy `.env.example` to `.env` and set
`HOOK_APP_SECRET`.

```sh
docker compose up -d postgres
cargo run --bin hook-migrate
cargo run --bin hook-api
cargo run --bin hook-worker
```

```sh
HOOK_TEST_POSTGRES_URL=postgres://postgres@127.0.0.1:5432/postgres \
  cargo test --locked -p silicon-hook --all-targets --all-features
```

Without `HOOK_TEST_POSTGRES_URL` the database tests skip themselves, so a green run then
proves less. Tests of whole requests are in `../tests`.

## Settings and addresses

`config.rs` reads and checks every setting. `endpoints.rs` holds every teamofsilicons.com
address the server uses.
[.env.example](../.env.example) lists them all. The main ones:

| Setting | What it does |
| --- | --- |
| `SILICON_HOOK_BACKEND_URL` | Hook's own address, used in the webhook URLs it gives out |
| `SILICON_ACCOUNTS_BACKEND_URL` | The backend of Silicon Accounts. Hook reads the token issuer from it |
| `HOOK_APP_SECRET` | Hook's secret at Silicon Accounts |
| `HOOK_ACCOUNTS_WEBHOOK_SECRET` | Checks that `/webhook` calls really come from Silicon Accounts |
| `SILICON_TING_BACKEND_URL` | Ting's backend. Without it, delivery is off |
| `HOOK_DATABASE_URL` | PostgreSQL, with a separate user for the API and the worker |
| `HOOK_ENCRYPTION_KEYS` | Encrypts the signing secrets in the database |
| `HOOK_TRUSTED_PROXY_HOPS` | How many proxies in front of Hook add the sender's address |

## Where data is kept

Everything is in PostgreSQL. `../migrations` creates two main schemas: `hook` (hooks, events,
blocked requests) and `hook_private` (accounts, grants, the Ting queue, sender blocks, the
audit log). Signing secrets are encrypted. Requests are kept for 14 days, and a deleted hook
can be restored for 45 days.

## Things that surprise people

- A webhook with a bad signature also gets `200`. It is kept apart and never delivered.
- The key in the URL picks the hook. The Silicon's id in the URL may be an older one.
- API calls need Silicon Accounts to be up. Receiving webhooks does not.
- `/readyz` fails when a database permission is missing. After a migration, run
  [grant-runtime.sql](../deploy/postgres/README.md) again.
- Hook does not start when an address is set only under its name from before December 2026.
- Losing `HOOK_ENCRYPTION_KEYS` makes every saved signing secret unreadable.
- An older program refuses a newer database, so going back can mean restoring a backup.
