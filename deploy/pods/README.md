# Hook as pods

Last updated: 2026-12-29

## What this is

A pod is one running copy of Hook's server in its own small box. Several copies run at once, and any
of them can stop at any moment. The infrastructure starts them from two files:

| File | What it says |
| --- | --- |
| [../../Dockerfile](../../Dockerfile) | How the image is built. It holds one program, `/server`, and no shell. |
| [../pod.yaml](../pod.yaml) | What the copies need: programs, settings, secrets, sizes. |

These checks exercise the image used by the running pods.

| File | What it does |
| --- | --- |
| `test.sh IMAGE` | **All backend tests** against a finished image. The deploy runs it before anything goes live. |
| `two-copies.sh [IMAGE]` | The first part of it: what must hold for the database, for restarts and for several copies. |
| `api-test.py` | The second part: every call in `openapi.yaml`, asked right and wrong. |
| `neighbours.Dockerfile` | Stand-ins for Accounts and Ting, for these tests only. |

## How it works

The image has one program with three commands:

| Command | What it does | Database login |
| --- | --- | --- |
| `/server serve` | The API, and sending accepted events to Ting | api |
| `/server worker` | Deletes what is past its keeping time | worker |
| `/server migrate` | Runs once before an update: database changes, then the rights of the two logins above | migrator |
| `/server link-identities --file mapping.csv --dry-run` | Review the one-time mapping before applying it without `--dry-run` | migrator |

A copy keeps nothing for itself. Everything is in PostgreSQL:

- **Sending to Ting.** A copy reserves up to 100 sends for 90 seconds, sends them, and writes down
  each confirmation. No other copy takes a reserved event. If a copy dies in between, another one sends the
  event again with the same key, and Ting recognizes it.
- **Cleaning up.** One worker at a time holds a lock on its database connection. If it dies, the
  database ends the connection and the lock is free again.
- **Asking Accounts for people.** All copies share one count, so together they stay under the limit
  Accounts has for one app. If the count can't be read, nobody is looked up and the caller is told to
  try again. That way a broken count can't get Hook blocked at Accounts.
- **Proofs for Ting.** Each copy gets its own from Accounts. They don't end each other.

In memory there are only copies of things kept elsewhere: Accounts' public keys, the proof for Ting,
and recent sign-in checks. Each copy listens for sign-outs.

### The three database logins

| Login | Owns | May |
| --- | --- | --- |
| migrator | the database and its tables | change tables and give rights |
| api | nothing | what [the manifest](../postgres/README.md) lists for the API |
| worker | nothing | read and delete old records, nothing else |

None of them is a superuser or has `BYPASSRLS`: PostgreSQL skips the row rules for both without
saying so. In production `serve` and `worker` never become ready with a login that is too powerful,
that owns the tables, or that belongs to the other program. The log says which one it is.

The infrastructure creates them once, before the first `migrate`:

```sql
CREATE ROLE hook_migrator       LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE silicon_hook_api    LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE silicon_hook_worker LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE DATABASE hook OWNER hook_migrator;
```

Other names are fine: set `HOOK_API_DATABASE_ROLE` and `HOOK_WORKER_DATABASE_ROLE` for `migrate`.
On RDS, the user that creates a database for another role must first be a member of that role.
Hook runs on PostgreSQL 16 and newer and is tested on 18.

### Stopping

`SIGTERM` starts one deadline of 25 seconds (`HOOK_SHUTDOWN_TIMEOUT_SECONDS`) for everything:

1. `/readyz` says 503 at once. Requests are still accepted for 5 seconds
   (`HOOK_SHUTDOWN_DRAIN_SECONDS`), so the load balancer turns away first.
2. No new connections. Running requests finish.
3. Sending to Ting stops last, so what this copy accepted at the end is still sent by it. What is
   left waits in the database for another copy.

## Run and test

```sh
docker build --tag hook --build-arg "GIT_COMMIT_SHA=$(git rev-parse HEAD)" .
bash deploy/pods/test.sh hook
```

It needs Docker, `python3` and `openssl`. It starts PostgreSQL 18, made-up stand-ins for Accounts and
Ting (`examples/pod_neighbours.rs`) and the copies, each with a read-only disk, 256 MB of memory and only
the settings that `pod.yaml` names. It prints one line for each check and removes everything at the end.
It ends with 0 only if every check ran and passed. One check kills the accepting copy while Ting is
away and requires the survivor to deliver before restarting it. Another kills both copies during a send and
waits for the 90-second lease to expire. Every pull request runs it on GitHub.

`GET /api/version` names the commit that was given to the build. In a pull request that is GitHub's test
merge, on `main` the real commit. Without the argument it says `unknown`.

`docker compose up --build` starts Hook on your computer in the same way, with
`docker compose up --scale worker=2` also two workers.

Left out: messages to live connections, because Hook has none.

## Settings and addresses

[.env.example](../../.env.example) explains every setting. The ones to get right:

- **`TRUSTED_PROXY_NETWORKS`** comes from the infrastructure, so it is not in `pod.yaml`: the networks of
  the load balancer, separated by commas. Only a request from one of them may name its sender in
  `X-Forwarded-For`, and the sender is the last address there that is in none of them. An address inside
  these networks is never counted or blocked, also when the header is missing or broken. **Without this
  setting Hook takes the load balancer for the sender of every webhook**: twenty with a wrong signature,
  from anybody, then block all webhooks of a hook for a day. That is why the server does not start in
  production when both this and the next one are missing.
- `HOOK_TRUSTED_PROXY_HOPS` is the older way, a number of proxies. Today's server uses it. It is not read
  when the networks are set.
- **`SILICON_TING_BACKEND_URL`**: without it Hook delivers nothing. It says so in its log and in
  `/readyz`, but it is ready.
- **`HOOK_CONCURRENCY_LIMIT`** is 256: so many requests are worked on at a time. A webhook over 64 KB has
  its own, fewer places, because it needs about four times its size in memory while it is saved. At most
  48 of them arrive at once and 16 are worked on, so all of these stay under 180 MB of the 256 MB
  that a pod may use. The others wait a moment. A slow or large upload never holds up a small webhook,
  and `/healthz` and `/readyz` never wait. The numbers are in `src/api/places.rs`.
- Answers with captured requests can be large and stay in memory until they are read. All of them together
  get 48 MB, an account gets two at a time, and one that is not read within a minute is cut off
  (`src/api/pages.rs`).
- **`HOOK_ENCRYPTION_KEYS`** must be exactly the key that is in use today. Without it, no saved
  signing secret can be read.

### Certificates for the database

Production refuses a database address without TLS. The infrastructure puts Amazon's public certificates
into every pod as `/certificates/rds.pem`, and all three addresses end like this:

```
postgres://...?sslmode=verify-full&sslrootcert=/certificates/rds.pem
```

Hook needs nothing else for it, and `test.sh` uses the same form with a made-up certificate.
`sslmode=require` would start without the file, but it doesn't check whom it is talking to.

## Where data is kept

In PostgreSQL. Today it runs on Hook's own server, so the data moves too.

**The copy for that move must be made by a login that sees every row**: a superuser, or one with
`BYPASSRLS` that is used for nothing else. The row rules also apply to the owner of the tables. With a
normal login `pg_dump` stops with an error, or with `--enable-row-security` it leaves rows out. Compare
the counts of all tables afterwards. Stop the API and the worker before the last copy: the API writes
with every webhook and sends to Ting by itself.

A practice copy must not reach the real Ting: leave `SILICON_TING_BACKEND_URL` empty there. The worker
deletes old records on its own, so start it only on a copy that may lose them.

## Things that surprise people

- An update changes the database first. The old copies keep running with the newer database, so a
  migration may only add things.
- `migrate` of an older version leaves a newer database alone, its rights included.
- Hook 1.1.4 and older are not ready with a database that has migration 22 or later. Going back that
  far needs the database it had before.
- Each copy sends on commit and scans for missed work every 30 seconds by default.
  PostgreSQL leases serialize batches per Silicon. Retries keep the same producer keys.
- `/readyz` checks everything until it is right once. After that it only asks whether the database
  answers. It never asks Accounts or Ting.
- If the load balancer needs longer than 5 seconds to notice a stopping copy, raise
  `HOOK_SHUTDOWN_DRAIN_SECONDS`. It has to stay below the deadline.
- `docker run` on your own computer: Hook accepts plain `http` for Accounts and Ting only on the same
  machine. That is why all containers of the test share one network.
