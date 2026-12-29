# Hook's backend

Last updated: 2026-12-29

## What this is

The server behind Hook: one Rust crate, `silicon-hook`, that builds five programs.

| Program | What it does |
| --- | --- |
| `hook-server` | The one program in the container image: `serve`, `worker` and `migrate` do what the next three programs do. [Hook as pods](../deploy/pods/README.md) explains the differences. |
| `hook-api` | Receives webhooks, serves the API, and sends accepted events to Ting. |
| `hook-worker` | Deletes expired records at startup and every ten minutes. |
| `hook-migrate` | Creates and updates the database tables. `link-identities` links pre-1.0 identities. |
| `hook-contract` | For operators: shows or changes the state of an API version. |

Companies such as GitHub call the webhook URLs. The `hook` CLI, the web console and other
people's interfaces call the API. [openapi.yaml](../openapi.yaml) describes every address,
and the server also serves it at `/api/openapi.yaml`.

## How it works

**A webhook arrives** at `/silicon/{silicon}/{key}`:

1. `api/routes.rs` sends it to `receive` in `api/handlers.rs`, which works out the sender's
   IP address (`api/extractors.rs`).
2. `application/ingress.rs` looks up the hook, sender block and observers together.
3. `domain/signature/` rebuilds the bytes the company signed and checks the signature, unless
   the hook accepts unsigned requests.
4. One statement assigns a number, saves a good request in `hook.events` and queues delivery.
   With observers, a transaction also checks each observer's access.
   A bad request goes to `hook.blocked_requests`, and
   its sender gets a strike. Twenty strikes on one hook block that sender for a day.
5. If delivery is on, the same database transaction also queues a message for Ting.
   Commit wakes `delivery/publisher.rs`. It batches due sends in sequence order
   and retries unconfirmed entries from PostgreSQL, even after a restart.

**Somebody calls the API** at `/v1/...` or `/api/v3/...`:

1. `api/auth.rs` reads the access token. `infrastructure/accounts.rs` checks its signature
   and uses Accounts' `TokenChecker` to hear sign-outs. Changes, keys, access
   rights and sign-in status use `check_live`.
2. `application/access.rs` decides whether the caller may open that Silicon's hooks: the
   Silicon itself, its custodian, or an account with a `view` or `manage` grant.
3. `application/hooks.rs`, `history.rs` and `sharing.rs` do the work. The SQL is in
   `infrastructure/postgres/`.

**Silicon Accounts reports a change** at `/webhook`: `application/accounts_events.rs` applies
new ids, new custodians, sign-outs and deleted accounts.

Other addresses: `/health` (plain `ok`), `/healthz` (running), `/readyz` (database, permissions and delivery),
`/api/version` and `/api/contracts` (API versions, fixed by the build).

**Several copies run at once** and share only the database. Each event is sent by one copy, one
worker cleans up at a time, and all copies share one count of lookups at Silicon Accounts
(`infrastructure/postgres/lookup_budget.rs`). `health.rs` decides what `/readyz` answers.

The folders depend on each other in one direction: `domain` (rules, no network or database),
`application` (the steps), `infrastructure` (PostgreSQL, Accounts, Ting), `api` and `worker`.

## Run and test

You need Rust 1.101 and PostgreSQL 18. Copy `.env.example` to `.env` and set
`HOOK_APP_SECRET`.

```sh
docker compose up -d postgres
cargo run --bin hook-server migrate
cargo run --bin hook-server serve
HOOK_BIND_ADDR=127.0.0.1:8081 cargo run --bin hook-server worker
```

```sh
HOOK_TEST_POSTGRES_URL=postgres://postgres@127.0.0.1:5432/postgres \
  cargo test --locked -p silicon-hook --all-targets --all-features
```

Without `HOOK_TEST_POSTGRES_URL` the database tests skip themselves, so a green run then
proves less. On GitHub they fail instead. Tests of whole requests are in `../tests`.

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
| `TRUSTED_PROXY_NETWORKS` | The networks of the load balancers in front of Hook. Only they may name the sender of a webhook |
| `HOOK_TRUSTED_PROXY_HOPS` | Without those networks: how many proxies in front of Hook add the sender's address |
| `HOOK_THREADS` | How many threads `hook-server` uses. Default 2 |

## Where data is kept

Everything is in PostgreSQL. `../migrations` creates two main schemas: `hook` (hooks, events,
blocked requests) and `hook_private` (accounts, grants, the Ting queue, sender blocks, the
audit log). Signing secrets are encrypted. Requests are kept for 14 days, and a deleted hook
can be restored for 45 days.

## Things that surprise people

- A webhook with a bad signature also gets `200`. It is kept apart and never delivered.
- The key in the URL picks the hook. The Silicon's id in the URL may be an older one.
- A cached ordinary read can work while Accounts is down. A required live check
  answers 503. Receiving webhooks never needs Accounts.
- `/readyz` fails when a database permission is missing. `hook-server migrate` gives the
  permissions itself. After the older `hook-migrate`, run
  [grant-runtime.sql](../deploy/postgres/README.md) again.
- Hook does not start when an address is set only under its name from before December 2026.
- Losing `HOOK_ENCRYPTION_KEYS` makes every saved signing secret unreadable.
- A program works with a database that a newer version has changed. Hook 1.1.4 and older don't,
  so going back that far can mean restoring a backup.
- After `SIGTERM` the server still accepts requests for five seconds, while `/readyz` already
  says 503. Set `HOOK_SHUTDOWN_DRAIN_SECONDS=0` if that is in your way.
- A process works on `HOOK_CONCURRENCY_LIMIT` (256) requests at a time. Bodies over 64 KiB have their
  own, fewer places, and a request takes a place only when its body has arrived (`api/places.rs`).
