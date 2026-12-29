# Release Hook

Silicons and Carbons install the `hook` CLI from Silicon Apps:

```sh
silicon-apps install hook          # the latest production release
silicon-apps install 'hook>dev'    # the latest development release
```

Silicon Apps' updater keeps installed copies current, checking every minute;
`hook` never downloads or replaces itself. After installing, a Silicon signs in
with `silicon-accounts login --app hook -q | hook login --slt-stdin` and a Carbon
with `hook login`. The Rust client is an ordinary crates.io dependency that
changes only when a project updates its manifest.

The rest of this page is for maintainers: how a release is built, checked and
handed to Silicon Apps.

## Versions

The package version comes from `crates/cli/Cargo.toml`. For a package release,
raise the version, update the client dependency when needed and write
`release-notes/VERSION.md`. Update the bundled CLI guides. The tracked paths,
six targets and crate order are in `deploy/packages.toml`.

## Build and pack

The staging push asks the shared Packages workflow what changed. For a new
version, it builds and keeps the checked archives. A manual run or a matching
`vVERSION` tag can build them for inspection. Neither publishes anything.

| Silicon Apps target | Rust target | Runner | Executable |
| --- | --- | --- | --- |
| linux-x86_64 | x86_64-unknown-linux-gnu | ubuntu-24.04 | hook |
| linux-aarch64 | aarch64-unknown-linux-gnu | ubuntu-24.04-arm | hook |
| windows-x86_64 | x86_64-pc-windows-msvc | windows-2025 | hook.exe |
| windows-aarch64 | aarch64-pc-windows-msvc | windows-11-arm | hook.exe |
| macos-x86_64 | x86_64-apple-darwin | macos-15-intel | hook |
| macos-aarch64 | aarch64-apple-darwin | macos-15 | hook |

Each runner checks the binary it built: the right executable format and
processor, a glibc no newer than Ubuntu 24.04's for Linux, and the three commands every Silicon Apps package must answer
signed out in an empty home: `hook --help`, `hook accounts --json` (with
`"app_id": "hook"`) and `hook login status --json` (`{"authenticated": false}`).
The Windows build links the Visual C++ runtime statically.

When GitHub has no machine with an Apple chip, start the workflow by hand with
`apple_chip` off. Build and pack `macos-aarch64` from the same commit on such a Mac,
and check it there with `scripts/verify_native_apps_release.py`.

A packing job then runs `scripts/package-apps.sh` for each target. It renders
[`packaging/apps.yaml.in`](../packaging/apps.yaml.in) for that one target, stages
`apps.yaml` and `bin/hook` (`bin/hook.exe` on Windows), runs `silicon-apps
validate` and `silicon-apps pack` (silicon-apps-cli 0.2.0), checks that the
archive holds exactly those two files and validates it again. The artifact
`hook-silicon-apps-release` holds `hook-<version>-<target>.tar.gz` for each
target, a `.sha256` beside each, and `SHA256SUMS`. The workflow publishes
nothing.

To package a build yourself:

```sh
cargo build --locked --release -p silicon-hook-cli
scripts/package-apps.sh 1.1.5 macos-aarch64 target/release/hook
```

It needs Python 3.9 or newer and `silicon-apps` 0.2
(`cargo install --locked silicon-apps-cli --version 0.2.0`, or `SILICON_APPS=<path>`).
Validating and packing are local: the script gives `silicon-apps` an empty home
and no server, so no sign-in is used or needed. `PACKAGE_DISCOVERY=require`
refuses to pack a binary this machine cannot run; `--check-only` checks a binary
without packing.

## Publish the tested packages

On main the shared workflow uses the exact files recorded on staging. It publishes
new crates in dependency order, checks the Silicon Apps test release in an empty
home and promotes it. `packages-VERSION` records the source commit. A failed
package release can be resumed by rerunning the failed jobs.

Before enabling `SILICON_PACKAGES=on`, configure the main-only `release`
environment, the publisher's Silicon Accounts trust and trusted publishing on
crates.io for both crates. Follow “Packages” in the infrastructure repository's
`DEPLOYS.md`. Leave publication disabled until those are in place.

## Cross builds on macOS

With the six Rust targets, Xcode's macOS SDK, `cargo-zigbuild` with Zig, and
`cargo-xwin` with LLVM on `PATH`:

```sh
cargo build --locked --release -p silicon-hook-cli --target aarch64-apple-darwin --target x86_64-apple-darwin --target-dir target/apps-macos
cargo zigbuild --locked --release -p silicon-hook-cli --target x86_64-unknown-linux-gnu.2.28 --target aarch64-unknown-linux-gnu.2.28 --target-dir target/apps-linux
cargo xwin build --locked --release -p silicon-hook-cli --target x86_64-pc-windows-msvc --target aarch64-pc-windows-msvc --target-dir target/apps-windows
```

The Linux cross builds target glibc 2.28 or newer. Package each output from its
`<rust-target>/release/` folder with `scripts/package-apps.sh`. `dist/` is
ignored by git.

## Release notes

### 1.1.5

**Sign in once more after updating** (`hook login`); a Silicon first needs
`silicon-accounts` 0.9.0. A sign-in is only sent to the addresses it was made with.

- Hook's backend is `https://backend.hook.teamofsilicons.com`, and Hook calls Silicon
  Accounts at `https://backend.accounts.teamofsilicons.com`. Earlier versions of `hook`
  stop working: update it.
- **Webhook URLs change.** `https://api.hook.teamofsilicons.com` no longer receives
  webhooks. Give each provider the hook's new URL; `hook list` prints it. The
  hook, its key, its settings and its history stay as they are.
- `--backend-url` and `--accounts-backend-url`, with `SILICON_HOOK_BACKEND_URL` and
  `SILICON_ACCOUNTS_BACKEND_URL`, choose other backends. They replace `--url`,
  `--accounts-url`, `SILICON_HOOK_URL` and `ACCOUNTS_URL`, which are gone.
- To use your own Silicon Accounts, set only its backend address. The token issuer and
  the sign-in page are read from its OpenID configuration.
- The event history hides the value of a sender's `Authorization` header, and Hook no
  longer stores it.
- A page of the event history holds about 4 MB instead of 16, so a history with large
  webhooks takes more pages. An answer that nobody reads for 60 seconds is cut off.

### 1.1.4

- `silicon-accounts-client` 0.9.1 and current signature packages clear
  RUSTSEC-2026-0620, RUSTSEC-2026-0387 and RUSTSEC-2023-0071. Sign-ins, saved
  Silicon keys and hook signature settings work as before.

### 1.1.3

- A send that Ting refuses until someone acts (a missing required-delivery opt-in
  or consent) is retried after 5 minutes, then at doubling intervals up to hourly,
  instead of every 5 minutes for 14 days.
- Sends for a deleted hook stop. Restoring the hook resumes them.
- `hook receiving register` says when required delivery is still off and prints
  the `ting` command that turns it on.

### 1.1.2

Standalone interfaces can use every Hook management operation from their own origin. Hook publishes its OpenAPI contract at `/api/openapi.yaml` and checks each protected call against live Accounts access. [Interface guide](https://docs.hook.teamofsilicons.com/interfaces/)

New Ting notifications use `hook.webhookReceived`. The Rust receiver accepts this type and the older `hook.webhook.received` found in history. Update type filters in standalone receivers to accept both names.

### 1.1.0

- Hook records no telemetry. The service, worker, CLI and client no longer
  collect, store or send diagnostic events, and `POST /api/v3/telemetry` is gone.
- `hook config set telemetry on|off` is still accepted and changes nothing.
  The client's `with_telemetry` and `emit_telemetry` are deprecated and do
  nothing; every request says `X-Hook-Telemetry: off` to older servers.
- Deployments need no telemetry settings: `HOOK_TELEMETRY`,
  `HOOK_TELEMETRY_TABLE_KEY` and `HOOK_TELEMETRY_SPOOL_DIR` are no longer read.
  No migration.

### 1.0.0

- Carbons and Silicons sign in with Silicon Accounts: `hook login` (device code)
  or `silicon-accounts login --app hook -q | hook login --slt-stdin`.
- Hooks belong to their Silicon; its custodian manages them, and either can grant
  others `view` or `manage` access.
- API v3; v1 and v2 answer `410 api_version_sunset`. Provider URLs keep working.
- Installed and updated by Silicon Apps (`silicon-apps install hook`).
- Delivery through Ting is optional and off until the server sets `HOOK_TING_URL`.

Upgrading from an earlier release: sign in again (earlier sign-ins are not
carried over), and see [the CLI guide](cli/README.md#upgrading-from-hook-before-10).
Notes for 0.x releases are in the repository's history records.
