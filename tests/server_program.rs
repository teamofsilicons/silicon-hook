//! What `hook-server` says when it cannot start. A pod that ends without a word
//! leaves nobody a way to find out why.

use std::process::{Command, Output};

use anyhow::{Context as _, Result};
use serde_json::Value;

/// Everything `serve` needs in production except what names the load balancer.
const SETTINGS: [(&str, &str); 9] = [
    (
        "HOOK_DATABASE_URL",
        "postgres://api:made-up@127.0.0.1:1/hook?sslmode=verify-full&sslrootcert=/certificates/rds.pem",
    ),
    (
        "SILICON_HOOK_BACKEND_URL",
        "https://backend.hook.example.test",
    ),
    (
        "SILICON_ACCOUNTS_BACKEND_URL",
        "https://accounts.example.test",
    ),
    ("SILICON_TING_BACKEND_URL", "https://ting.example.test"),
    ("HOOK_ENCRYPTION_CURRENT_VERSION", "1"),
    (
        "HOOK_ENCRYPTION_KEYS",
        "1:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
    ),
    (
        "HOOK_CURSOR_SIGNING_KEY",
        "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg",
    ),
    ("HOOK_APP_SECRET", "made-up-app-secret-for-this-test"),
    (
        "HOOK_ACCOUNTS_WEBHOOK_SECRET",
        "made-up-webhook-secret-for-this-test",
    ),
];

fn run(command: &str, settings: &[(&str, &str)]) -> Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hook-server"))
        .arg(command)
        .env_clear()
        .env("HOOK_ENVIRONMENT", "production")
        .envs(settings.iter().copied())
        // Away from this folder, so that no `.env` of a developer is read.
        .current_dir(std::env::temp_dir())
        .output()
        .context("run hook-server")
}

/// The reason in the last line of the log, which is the only error in it.
fn reason(ended: Output) -> Result<String> {
    assert_eq!(ended.status.code(), Some(1), "{ended:?}");
    assert_eq!(ended.stderr, b"", "it is said once");
    let log = String::from_utf8(ended.stdout)?;
    assert_eq!(log.matches("\"ERROR\"").count(), 1, "{log}");
    let last: Value = serde_json::from_str(log.lines().last().context("nothing in the log")?)?;
    let reason = last["error"].as_str().context("no reason in the log")?;
    Ok(reason.to_owned())
}

#[test]
fn a_migration_that_fails_says_why_and_gives_nothing_away() -> Result<()> {
    // Nothing listens on this port.
    let address =
        "postgres://some-login:some-password@127.0.0.1:1/some-database?sslmode=verify-full";
    let ended = run(
        "migrate",
        &[
            ("HOOK_MIGRATOR_DATABASE_URL", address),
            ("HOOK_DATABASE_ACQUIRE_TIMEOUT_SECONDS", "1"),
        ],
    )?;
    let log = String::from_utf8(ended.stdout.clone())?;
    for secret in ["some-login", "some-password", "127.0.0.1", "some-database"] {
        assert!(!log.contains(secret), "{log}");
    }
    let reason = reason(ended)?;
    assert!(
        reason.starts_with("Hook cannot connect to its database: "),
        "{reason}"
    );
    Ok(())
}

#[test]
fn a_server_that_cannot_start_says_why_in_its_log() -> Result<()> {
    let reason = reason(run("serve", &SETTINGS)?)?;
    assert!(reason.contains("TRUSTED_PROXY_NETWORKS"), "{reason}");
    assert!(reason.contains("HOOK_TRUSTED_PROXY_HOPS"), "{reason}");
    Ok(())
}

#[test]
fn it_says_why_also_when_nothing_is_logged() -> Result<()> {
    let quiet = [&SETTINGS[..], &[("HOOK_LOG_FILTER", "tower_http=info")]].concat();
    for (settings, reason) in [
        (&quiet[..], "TRUSTED_PROXY_NETWORKS"),
        (&SETTINGS[1..], "HOOK_DATABASE_URL"),
    ] {
        let ended = run("serve", settings)?;
        assert_eq!(ended.status.code(), Some(1), "{ended:?}");
        let said = String::from_utf8(ended.stderr)?;
        assert!(said.contains(reason), "{said}");
    }
    Ok(())
}
