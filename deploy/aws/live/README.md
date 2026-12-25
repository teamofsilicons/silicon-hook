# What runs Hook today

Read from the server on 2026-12-26. These files are a record, not an installer.

Since 2026-12-25 Hook's API, worker and database run on `silicon-small-apps`, a
`t4g.small` that Hook shares with other apps. The dedicated server of the
`silicon-hook-standalone` stack no longer exists. The stack is still in AWS, and
its bucket still holds Hook's backups. Do not update the stack to deploy Hook.

| File | On the server |
| --- | --- |
| [Caddyfile.hook](Caddyfile.hook) | Hook's two sites in `/etc/caddy/Caddyfile`. The other apps' sites are left out. |
| [hook-backup.sh](hook-backup.sh) | `/usr/local/sbin/hook-backup`, the daily database copy |
| [hook-backup.service](hook-backup.service), [hook-backup.timer](hook-backup.timer) | `/etc/systemd/system/`, daily at 03:45 UTC |
| [silicon-hook-accounts-api.service](silicon-hook-accounts-api.service), [silicon-hook-accounts-worker.service](silicon-hook-accounts-worker.service) | `/etc/systemd/system/`, without the overrides below |

## Which build runs

| Service | Commit | Version |
| --- | --- | --- |
| API | `43fdaacfbe2ea0ab937571712093c95a9a6da255` | 1.1.3 |
| Worker | `b42bcbf799464f2bf7969c2077bc74a1ea962798` | 1.1.0 |

The API's service file names `b42bcbf`, but override files in
`silicon-hook-accounts-api.service.d/` replace its `ExecStart`, and the last one
wins:

1. `50-ting-compat.conf` sets `HOOK_TING_URL` and an October build.
2. `60-interface-api.conf` sets `80a9150`.
3. `70-ting-pending-retries.conf` sets `43fdaac`, the build that runs.
4. `90-shared-host.conf` blocks the AWS metadata addresses. The worker has this one too.

**Before the next backend release**, update or remove the first three. Otherwise
the API keeps starting `43fdaac` whatever its service file says. Keep
`HOOK_TING_URL`: Ting delivery needs it.
