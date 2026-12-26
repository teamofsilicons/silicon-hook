# Move Hook to backend.hook

Prepared on 2026-12-26 and **not live**. What runs today is in [live](../live/README.md).

Hook's backend moves to `https://backend.hook.teamofsilicons.com`.
`https://api.hook.teamofsilicons.com` is given up: it serves no API calls and receives
no webhooks. Hooks, their keys, settings and history stay in the database as they are.
Only the start of each webhook URL changes.

1. Wait until `https://backend.accounts.teamofsilicons.com/.well-known/openid-configuration`
   answers. Hook calls Silicon Accounts there.
2. Install the new API build. First update or remove the override files that pin an
   older build ([live](../live/README.md#which-build-runs)).
3. In the API's settings, set the new names. Hook does not start while an address is
   set under its former name only.

   | Setting | Value | Instead of |
   | --- | --- | --- |
   | `SILICON_HOOK_BACKEND_URL` | `https://backend.hook.teamofsilicons.com` | `HOOK_PUBLIC_BASE_URL` |
   | `SILICON_ACCOUNTS_BACKEND_URL` | `https://backend.accounts.teamofsilicons.com` | `ACCOUNTS_URL` |
   | `SILICON_TING_BACKEND_URL` | the value of `HOOK_TING_URL` | `HOOK_TING_URL` |

4. Replace Hook's two sites in `/etc/caddy/Caddyfile` with the one in
   [Caddyfile.hook](Caddyfile.hook). From then on every webhook sent to `api.hook` is
   lost, unless its provider sends it again later. DNS for `backend.hook` already points
   at the server.
5. At Silicon Accounts, move Hook's own webhook to
   `https://backend.hook.teamofsilicons.com/webhook`, right after step 4. At startup the
   API logs whether the address is right.
6. Check `/healthz` and `/readyz` on `backend.hook`.
7. Release the CLI and the console, which call `backend.hook`.
8. Every owner gives their providers the new webhook URLs. `hook list` and the
   console show them.
9. Remove the DNS record of `api.hook`.
