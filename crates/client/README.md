# Hook's Rust client

Last updated: 2026-12-26

## What this is

`silicon-hook-client`, a Rust package on crates.io for calling Hook. The `hook` CLI uses it
for every network call, and other apps can too. It saves nothing and starts nothing: the
program that uses it keeps the tokens. The [public guide](../../docs/client/README.md) is
also the package's page on crates.io.

## How it works

1. `signin.rs` and `signin/flows.rs` get a token from Silicon Accounts. A person approves a
   code in the browser, and a Silicon hands over a short-lived token. They also refresh and
   end a sign-in.
2. `client.rs` holds the token and Hook's address. The first call asks `GET /api/version`
   which API version both sides know. Every later call uses that version.
3. `hooks.rs` and `access.rs` contain the calls: hooks, history, grants and allow-lists.
4. `delivery.rs` and `delivery/calls.rs` are for apps that receive events through Ting. They
   check that a message is real and fetch the full request from Hook.
5. `error.rs` turns a refusal into an error that keeps Hook's code, message and hint.

`models.rs` holds the shapes of the data.

## Run and test

```sh
cargo test --locked -p silicon-hook-client --all-targets
```

The tests start small stand-in servers and need no network. `examples/` has two programs that
need a running Hook.

## Settings and addresses

The package reads no settings. `Client::production()` uses `DEFAULT_URL` (in `lib.rs`) and
`SignIn::production()` uses `DEFAULT_ACCOUNTS_URL` (in `signin.rs`). `Client::new(url)` and
`SignIn::new(url)` take any other address: `https`, or `http` on this machine.

## Where data is kept

Nowhere. `Secret` hides a token in debug output and wipes it from memory when it is dropped.

## Things that surprise people

- Use a refresh token once. Silicon Accounts treats a second use as theft and ends the
  sign-in, so save the new pair before you use it.
- A call that changes something takes a `Mutation`. Reuse its key when you repeat the call
  after a lost answer, so that it does not happen twice.
- `with_telemetry` and `emit_telemetry` do nothing. They stay so that older code compiles.
