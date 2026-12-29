# Scripts

Last updated: 2026-12-29

## What this is

Tools for the people and agents who work on Hook: packing releases, running Hook on one
machine, and checking it from end to end. Hook itself does not use them when it runs.

| Script | What it does |
| --- | --- |
| `bundle-cli-docs.py` | Copies the guides into the CLI. `--check` fails when the copy is old. |
| `dev-accounts.sh` | Runs Hook on this machine with a local Silicon Accounts (`dev_accounts.py`). |
| `ting_stub.py` | Checks Hook's proofs and stands in for Ting, including batch sends. |
| `e2e-accounts.sh` | Checks Hook from end to end with real tokens (`e2e_accounts/`). |
| `e2e-interface.mjs` | Checks from a browser that a separate website can use Hook's API. |
| `package-backend.py` | Packs the backend programs for `deploy/native/install.py`. |
| `package-apps.sh` | Packs the CLI for Silicon Apps (`package_apps.py`, `../packaging`). |
| `verify_native_apps_release.py` | Runs a packed CLI on the system it was built for. |
| `deploy-docs.py` | Builds, checks and **publishes** the docs website. |
| `accounts_uuid128.py` | Changes old account ids in a database to the 128-bit form, from a list. A one-time step. |

## How it works

- **Releases:** the workflows in `../.github/workflows` build the programs and call the
  packing scripts. [releases.md](../docs/releases.md) has the steps.
- **Local stack:** `dev-accounts.sh start` builds Hook, creates a database, connects Hook to
  the local Silicon Accounts and starts the API and the worker. `stop` keeps the data and
  `down` removes it.

## Run and test

```sh
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The end-to-end scripts also need a local Silicon Accounts stack. Their settings are explained
at the top of `dev_accounts.py` and `e2e_accounts/__main__.py`.

## Settings and addresses

`HOOK_DEV_STACK_FILE` names the file that describes the local Silicon Accounts. The `HOOK_E2E_*`
settings name the tools the end-to-end check uses.

## Where data is kept

The local stack uses a PostgreSQL database called `hook_e2e`. Packed files go to `dist/`, which
git ignores.

## Things that surprise people

- `deploy-docs.py` changes the live docs website.
- `e2e-interface.mjs` uses the live Hook unless `HOOK_INTERFACE_API` names another one. It
  creates one hook and deletes it at the end.
- `accounts_uuid128.py` only shows what it would do until you tell it to apply the change.
