# Deploy the updated services and docs

## Service configuration

`hook-api` reads these variables (see `.env.example` for every setting):

| variable | purpose |
| --- | --- |
| `SILICON_HOOK_BACKEND_URL` | Hook's own address, in the webhook URLs it hands out. Required in production. |
| `SILICON_ACCOUNTS_BACKEND_URL` | The Silicon Accounts backend. Default `https://backend.accounts.teamofsilicons.com`. For your own Accounts it is the only address to set: the token issuer is read from its `/.well-known/openid-configuration`. |
| `HOOK_APP_ID` | Hook's app id at Silicon Accounts (the audience of its access tokens). Default `hook`. |
| `HOOK_APP_SECRET` | Hook's app secret (`sa_app_...`). Required. Server only. |
| `HOOK_ACCOUNTS_WEBHOOK_SECRET` | Signing secret of Hook's Silicon Accounts webhook (`POST /webhook`). Required in production. `HOOK_ACCOUNTS_WEBHOOK_PREVIOUS_SECRET` holds the old one during a rotation. |
| `HOOK_ACCOUNTS_TIMEOUT_SECONDS` | Deadline for one call to Silicon Accounts, 1 to 30 seconds. Default 5. |
| `SILICON_TING_BACKEND_URL` | Ting's backend. Unset turns delivery off: Hook still receives, verifies and stores every event, queues nothing, and says so in its logs, `/readyz` and the delivery routes. |
| `HOOK_TING_APP_ID` | Ting's app id at Silicon Accounts, the receiving app of Hook's proofs. Default `ting`. |

These addresses had other names until December 2026: `HOOK_PUBLIC_BASE_URL`, `ACCOUNTS_URL`,
`ACCOUNTS_API_URL` and `HOOK_TING_URL`. Hook does not start while one of them is set without
its new name, and says which one to set.

`hook-server` is the program in the container image. `hook-server serve` reads the same variables as
`hook-api`; `hook-server worker` needs only `HOOK_DATABASE_URL`, and `hook-server migrate` only
`HOOK_MIGRATOR_DATABASE_URL`. [Hook as pods](https://github.com/teamofsilicons/silicon-hook/blob/main/deploy/pods/README.md)
describes the image, the three database logins and how to run several copies.

Plain `http` is accepted only for loopback hosts and never in production. Hook refuses to
start when a value is malformed, and names the variable and the reason. Variables from
earlier versions are no longer read; `hook-api` logs each one it finds together with what
replaced it.

Hook's sign-in setup at Silicon Accounts needs the webhook pointed at
`https://<hook backend>/webhook` with the six account events (`account.id_changed`,
`account.updated`, `account.deleted`, `membership.signed_out`, `membership.access_removed`,
`silicon.custodian_changed`). Set it with every update, `PUT /v1/apps/hook/webhook` and
`{"url": "https://<hook backend>/webhook", "events": null}`: setting only the URL keeps
update picks made earlier, and the recommended picks leave out `custodian_change`. At
startup `hook-api` reads the webhook settings once and logs either that every event it acts
on reaches it, or exactly what is missing (an update, the signing secret, a paused
subscription, another URL).

## Upgrade to Hook 1.0

1. Back up the PostgreSQL database and the matching encryption keys.
2. Run the new `hook-migrate`. Migration `0019` adds the Silicon Accounts identity columns
   next to the existing ones, Hook's account cache, grants, allow-lists, observer
   subscriptions and the identity inventory. It changes no existing value.
3. Reapply `deploy/postgres/grant-runtime.sql` for the API and worker roles.
4. Produce the identity mapping (one line per stored `si:`/`c:` id with its Silicon
   Accounts uuid; `hook_private.identity_links` lists every id Hook holds), review it,
   and run `hook-migrate link-identities --file mapping.csv --dry-run`, then without
   `--dry-run`. The report lists ids that are still unmatched and hooks without an owner.
   Running it again with a corrected file is safe.
5. Set the variables above and deploy the API and worker. Validate `/healthz`, `/readyz`,
   `/api/version` and `/api/contracts`, then provider ingress on an existing hook URL.

Provider URLs keep working throughout. Until a stored id is linked, its hooks keep
receiving but cannot be managed. API v1 and v2 answer `410 api_version_sunset`; deploy
the matching CLI, client and web before switching consumers.

## Where Hook runs

- **API, worker and PostgreSQL**: one ARM64 EC2 host behind Caddy at
  `https://backend.hook.teamofsilicons.com` (also the provider ingress host). The
  host serves no pages. Releases are native systemd bundles installed with `deploy/native/install.py`, which takes
  Hook's Silicon Accounts secrets on the first 1.0 install, backs up before it migrates
  and rolls back a failed switch ([native releases](../deploy/native/README.md),
  [the host](../deploy/aws/README.md)).
- **Web console**: a Next.js app on Vercel at `https://hook.teamofsilicons.com`. Its
  server signs Carbons in with Silicon Accounts, keeps the session in a sealed cookie
  and calls the API with the Carbon's access token; the browser never holds a token.
  Its sign-in setup at Silicon Accounts lists `https://hook.teamofsilicons.com/auth/callback`
  as a redirect URI.
- **Docs**: a static Vercel site at `https://docs.hook.teamofsilicons.com` (below).

Building or publishing this repository does not change those running services.
Rolling back a release does not reverse a migration: keep the backup the installer
takes before migrating.

## Next.js console deployment

The frontend root is `web/`, Node24 and pnpm10.33.0. Vercel reads `web/vercel.json`;
the frozen install, typecheck and Next build need no secrets. Runtime values are
`APP_ID=hook`, `APP_SECRET`, `SESSION_SECRET` and `SILICON_HOOK_URL` (the console's own
address). `SILICON_HOOK_BACKEND_URL` and `SILICON_ACCOUNTS_BACKEND_URL` have defaults; see `web/.env.example` and
[the console guide](../web/README.md). Secrets belong only on the server.

Self-hosting builds `web/Dockerfile` into a non-root Next standalone server on4200.
Keep HTTPS termination and register the exact production `/auth/callback` at
Accounts. The previous IAM cookies require a fresh sign-in. Switch the console
with the matching APIv3 release and retain the preceding Vercel deployment for
rollback. A frontend rollback cannot reverse database identity migrations.

## Documentation hosting

The documentation lives at [docs.hook.teamofsilicons.com](https://docs.hook.teamofsilicons.com). Its static Vercel build is generated from `docs/`, with full-text local search, per-page anchors, source links and the current OpenAPI download.

```sh
cd docs-site
npm ci
npm run build
npm run check
vercel deploy --prod
```

Configure the Vercel project root as `docs-site`. The `vercel.json` file declares the build and output directory. DNS needs only the `docs.hook` host record; preserve every unrelated domain record. Validate HTTPS, canonical URLs, the `/install.sh` entry point, search and internal links after publication. The site publishes the guides in `docs/` except `docs/history/` and `docs/migration/`.

## Bug-report email

The `bug-report.yml` GitHub workflow sends newly opened issues, including CLI reports and their optional PR links, through Postmark. Configure repository secret `POSTMARK_SERVER_TOKEN` and verify `hook@teamofsilicons.com` as a sender. Repository variable `POSTMARK_FROM_EMAIL` can override that sender. Repository secret `BUG_REPORT_RECIPIENTS` holds the recipients, separated by commas; without it only `bugs@teamofsilicons.com` gets the reports. Starting the workflow by hand checks both secrets and sends nothing. The workflow reads report text as data and never interpolates it into shell code. It sends no local logs or Hook credentials. See the [Postmark email API](https://postmarkapp.com/developer/api/email-api) for sender and server-token setup.

## Telemetry

Hook records no telemetry.

## CLI release artifacts

The [release workflow](releases.md) builds the CLI for six targets and packs one Silicon Apps archive per target; an author of the `hook` app uploads the Linux ones to Silicon Apps. Documentation deployment does not produce or publish CLI binaries.
