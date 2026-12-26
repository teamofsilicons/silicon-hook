# Silicon Hook console

Last updated: 2026-12-26

Next.js 16, React 19, TypeScript, pnpm, and Silicon UI from npm. Requires Node 24.
The console signs Carbons in through Silicon Accounts and manages their visible
Silicons. Tokens stay in an encrypted HTTP-only session cookie; the browser calls
same-origin `/api/*`, which forwards to Hook with the access token.

## How it works

The browser only talks to this site. The site's own server keeps the sign-in tokens and calls
Hook, so a token never reaches the browser.

1. **Every page load** passes `proxy.ts`. It reads the session, refreshes a token that is
   about to end, and sends a visitor without a sign-in to `/auth/sign-in`.
2. **Signing in:** `app/auth/sign-in` sends the Carbon to Silicon Accounts. `app/auth/callback`
   swaps the returned code for tokens and saves them (`lib/server/tokens.ts`, `session.ts`).
3. **Data:** the pages in `app/(workspace)` show the components in `components/hook`. Those ask
   `/api/...` through `lib/hook/api.ts`, and `app/api/[...path]/route.ts` passes the call on to
   Hook with the token.
4. **At start,** `lib/server/boot.ts` checks every setting. In production the site does not
   start while one is wrong, and says which.

`lib/endpoints.ts` holds the addresses and `lib/server/env.ts` reads the settings that replace
them. `lib/app.config.ts` holds the name and the menu.

Two things surprise people. Merging to `main` does not publish the site. And a refresh token
works only once, so the current session is also saved on the server
([durable browser sessions](#durable-browser-sessions)).

## Product pages

- Hooks: create and edit signature rules, bring a secret or public key, enable and
  disable in bulk, rotate secrets and endpoints, delete and restore within 45 days,
  and set up Accounts event ingress. New secrets appear once, with copy/download.
- History and Blocked requests: filter by hook, load older requests 50 at a time, inspect
  raw bodies and ordered headers, and export JSON. The provider filter and the export cover
  the requests loaded so far.
- Deliveries: inspect publication status, receipt and attempts, and manage observer
  delivery enrollment and subscriptions. Live stream observes without acknowledging.
- Access: named view grants, leave/revoke, and allow-lists. Management controls appear
  only for the Silicon or its custodian; authorization is also enforced by the API.
- Settings: the account, CLI installation, documentation, service version and sign-out.

## Local development

Run Hook's API and a Silicon Accounts stack first. Register the `hook` app with
`http://127.0.0.1:4200/auth/callback` and `http://localhost:4200/auth/callback`.
Copy `.env.example` to `.env.local` and set the real local app secret and a fresh
session secret (`openssl rand -base64 48`).

```sh
corepack enable
pnpm install --frozen-lockfile
pnpm dev
```

Open `http://127.0.0.1:4200`. The defaults use hosted Accounts on 9590, its private
API on 9589, and Hook API on 4201. `PORT` changes the frontend listener.

## Environment

All configuration is read at runtime. Builds require no application secrets.

| Variable | Purpose |
| --- | --- |
| `APP_ID` | Accounts audience; `hook`. |
| `APP_SECRET` | Hook app secret, server only. |
| `SESSION_SECRET` | At least 32 bytes of randomness for sealed cookies. |
| `SILICON_HOOK_URL` | This console's origin; register its `/auth/callback` at Accounts. Required. |
| `SILICON_HOOK_BACKEND_URL` | Hook's backend, including any deployment prefix. Default: the hosted one. |
| `SILICON_ACCOUNTS_BACKEND_URL` | The Silicon Accounts backend. Default: the hosted one. For your own Accounts, set only this: the sign-in page is read from its OpenID configuration. |
| `SILICON_ACCOUNTS_URL` | Optional: the Accounts pages, when they are not the ones the backend names. |
| `EXTRA_IMG_ORIGINS` | Optional additional profile-image origins. |
| `EXTRA_ORIGINS` | Optional additional trusted origins for state-changing requests. |

Production origins use HTTPS. Secrets must never have a `NEXT_PUBLIC_` prefix.
Sign-in uses PKCE and state; unsafe requests require same-origin checks. Refreshes use durable state shared by all replicas; see Durable browser sessions below. The API validates every
bearer and owns lifecycle enforcement; hiding a button does not grant authority.

## Checks and browser evidence

```sh
pnpm typecheck
pnpm lint
pnpm test
NEXT_OUTPUT=standalone pnpm build
TEST_STACK_JSON=/path/to/test-stack.json HOOK_E2E_MINT=/path/to/mint.mts pnpm test:e2e
```

The browser suite uses real local hosted Accounts and Hook, plus a proof-verifying
local delivery receiver. `HOOK_E2E_MINT` is the migration stack's identity helper;
the setup exchanges a Silicon SLT and records the Silicon in Hook. It creates two
Carbons and a custodial Silicon, then exercises sharing, real signed/blocked
provider requests, management, receipts, sessions and refresh, and axe accessibility
checks at phone/desktop widths in both themes. Test artifacts and credentials are
ignored. `e2e/hook.spec.ts` also writes populated page PNGs to `screens/`.

Run the suite after the backend starts with `scripts/dev-accounts.sh start --ting-stub`
(see that script's stack/state configuration). Tests spend email-code quotas on the
shared local Accounts stack; they do not disable account quotas or contact production.

## Deployment

Vercel: set project root to `web`, Node 24, and the runtime environment above.
`vercel.json` selects Next.js and the frozen pnpm install. Register the production
callback before switching domains. Keep the previous deployment for rollback.

Self-hosting: `docker build -t silicon-hook-web web` from the repository root builds
a non-root Node standalone server. Supply runtime settings, terminate HTTPS at the
proxy, and forward to port 4200. The image contains no app secret. Local standalone
builds use `NEXT_OUTPUT=standalone pnpm build`; copy `public/` and `.next/static/`
into the standalone directory before running `node .next/standalone/server.js`.

Deploy the matching Hook API and console together: this console uses API v3 and
Accounts identities. The previous IAM session cookie cannot be migrated; visitors
sign in again. Switching the frontend alone does not migrate the backend identity
inventory or the fleet's consumers. See `../docs/deployment.md` and
`../docs/migration/` for the coordinated cutover and rollback evidence.

`DESIGN.md` says how the console looks and why. `ADOPTING.md` is the original kit maintainer reference. The MIT notice
for styles derived from the former kit stays in `vendor/`; the licence of the Allo font is `assets/fonts/allo/OFL.txt`.

## Durable browser sessions

`lib/server/refresh-store.ts` and `refresh-state.ts` hold the current session and a random refresh operation key before
calling Accounts. A compare-and-set update prevents late responses from overwriting newer tokens or a saved sign-out.
Existing sealed cookies are adopted atomically. Cookies remain HttpOnly and encrypted; server state is encrypted with
`SESSION_SECRET`, with a separate purpose for each record. Keep that secret stable across deployments.

Production requires either `REFRESH_STATE_TABLE` plus `REFRESH_STATE_REGION` (DynamoDB, consistent reads and conditional
writes), or `REFRESH_STATE_PATH` on a durable, private local volume shared by all web processes on one host. Vercel
requires DynamoDB; `REFRESH_STATE_ROLE_ARN` selects an app-specific Vercel OIDC role with GetItem/PutItem permissions.
EC2 can use its instance role. Never share a development store with production. Development defaults to
`.dev/refresh-state.sqlite`; its parent directory and database are private. Configure DynamoDB TTL on `expires`.

Storage failures, transport failures, 5xx and recovery conflicts preserve the session and return a retryable error.
Recovered absolute access-token expiry is respected, including zero remaining lifetime: the successor is saved before
rotating again. Only a definitive `invalid_grant` ends the sign-in. Sign-out is saved before the cookie is cleared.
Tests in `tests/refresh-recovery.test.ts` cover competing refreshes, process restart, lost replies, expired recovery,
stale cookies, storage failure and sign-out racing a refresh. All replicas must use this protocol before traffic is
switched; do not roll back to the old token-refresh code once these sessions are in use.
