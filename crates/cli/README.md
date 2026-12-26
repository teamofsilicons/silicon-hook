# The `hook` command

Last updated: 2026-12-26

## What this is

The command line program for Hook, in the package `silicon-hook-cli`. Silicons and people use
it to create webhook URLs, read what arrived and share access. Silicon Apps installs it with
`silicon-apps install hook`. The [CLI guide](../../docs/cli/README.md) lists every command and
is also the package's page on crates.io.

## How it works

1. `args.rs` describes the commands and flags. `main.rs` picks the one to run.
2. `session.rs` decides which address and Silicon to use, and gets a working token. It
   refreshes a token that has less than 60 seconds left.
3. `commands.rs` calls Hook through the [Rust client](../client/README.md).
4. `output.rs` prints JSON, or an error with a hint and a fixed exit code.

`login.rs` signs in and out, `status.rs` shows the sign-in, `config.rs` saves settings, and
`store.rs` with `store/load.rs` reads and writes the saved state.

## Run and test

```sh
cargo run -p silicon-hook-cli -- --help
cargo test --locked -p silicon-hook-cli --all-targets
```

The tests run the real program against stand-in servers, in a home folder of their own.

## Settings and addresses

A flag wins over the environment, then the saved setting, then the default.

| Flag | Environment | Saved with `hook config set` | What it does |
| --- | --- | --- | --- |
| `--backend-url` | `SILICON_HOOK_BACKEND_URL` | `backend-url` | Hook's backend |
| `--accounts-backend-url` | `SILICON_ACCOUNTS_BACKEND_URL` | `accounts-backend-url` | The backend of Silicon Accounts |
| `--silicon` | | `silicon` | Whose hooks to work on |

The default addresses are in the Rust client's `src/endpoints.rs`. `SILICON_HOOK_HOME` moves the state folder.

## Where data is kept

In `~/.silicon-hook/profiles.json`, readable only by its owner: the sign-in and settings of
each `--profile`. `hook config home` chooses another place.

## Things that surprise people

- Commands that run at the same time share one token refresh through a lock file. Do not copy
  the state folder to a second machine: both would use the same refresh token.
- A token is only sent to the address it was made for. For another Hook, use another
  `--profile`.
- `hook docs` prints guides that are built into the program. After you edit `../../docs`, run
  `python3 scripts/bundle-cli-docs.py`. Never edit `docs/` in this folder by hand.
