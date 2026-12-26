# Deploying Hook

Last updated: 2026-12-26

## What this is

The files that put Hook's backend and database on a server. The people who release Hook use
them. The website and the docs site run on Vercel and are not part of this folder.

| Folder | What it holds |
| --- | --- |
| [aws/live](aws/live/README.md) | A copy of what runs today. **Start here.** A record, not an installer. |
| [aws/backend-address](aws/backend-address/README.md) | The steps for the move to `backend.hook`. |
| [pods](pods/README.md) | Hook as several copies of one container image. Not live yet. |
| [native](native/README.md) | The installer in every backend archive. It installs a release and goes back if it fails. |
| [postgres](postgres/README.md) | Which database rights the API and the worker get. |
| [aws](aws/README.md) | Sets up a new, dedicated host. |
| `parallel` | Set up the separate Hook 1.0 next to the older one in October 2026. |

## How it works

1. The workflow `Build deployment artifacts` builds the four programs for ARM64 Linux.
   `scripts/package-backend.py` packs them with the service files, the installer and a
   checksum of every file.
2. On the server, `native/install.py` checks the archive and shows what it would change.
   With `--apply` it makes a backup, stops Hook, updates the database and its rights, starts
   Hook again and checks it.
3. systemd keeps `hook-api` and `hook-worker` running. Caddy handles HTTPS in front of them.

## Run and test

```sh
python3 -m unittest discover -s scripts -p 'test_*.py'   # from the root of the repository
sudo python3 install.py                                  # on the server: only shows the plan
```

[docs/deployment.md](../docs/deployment.md) has the full steps.

## Settings and addresses

Each program has its own settings file on the server, readable only by root. The names are in
[.env.example](../.env.example). Never put a value from the server in this repository.

## Where data is kept

PostgreSQL runs on the same server as Hook. A timer copies the database to private storage
every day.

## Things that surprise people

- Today's server is not the one that `aws/standalone.yaml` creates. Do not update that stack
  to deploy Hook.
- Override files on the server decide which API build starts. Read
  [aws/live](aws/live/README.md#which-build-runs) before you install a new one.
- Merging to `main` deploys nothing.
- Going back to an older release does not undo a database change. It can need the backup.
