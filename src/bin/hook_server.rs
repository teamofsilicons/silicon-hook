//! Every Hook server program in one: the HTTP API, the retention worker and the
//! database migration. This is the program in the container image.

use silicon_hook::infrastructure::postgres::identity_links::{
    IdentityMapping, link_identities, parse_mapping,
};
use std::{path::PathBuf, process::ExitCode};

use anyhow::Context as _;
use silicon_hook::{
    api,
    config::{ApiSettings, MigrationSettings, ProcessSettings, WorkerProcessSettings},
    health::LoginRule,
    infrastructure::postgres::{self, MigrationOutcome, PostgresStore, migrate_and_grant},
    logging, runtime, worker,
};

const HELP: &str = "\
hook-server serve     Serve the HTTP API and send accepted events through Ting.
hook-server worker    Remove records past their retention, again and again.
hook-server migrate   Apply pending migrations and the runtime grants, then exit.

hook-server link-identities --file MAPPING.csv [--dry-run]
                                  Link the IAM-era ids stored in Hook to Silicon Accounts uuids.

link-identities reads a CSV with a header, `iam_public_id,accounts_uuid` (or
`iam_principal_id,iam_public_id,accounts_uuid`), one IAM id per line, such as
`si:cos,8HV`. An empty uuid removes a link. It refuses the whole file when any
line is malformed, an id appears twice, or one uuid is given to two ids.

In one transaction it records the links in hook_private.identity_links and
fills the Silicon Accounts uuid columns of hooks, events, blocked requests,
retired endpoint keys and audit rows that hold a mapped IAM id. The IAM-era
columns are never changed, so running it again with a corrected file is safe.
--dry-run does everything, prints the report, and rolls back.

It must run as the schema owner (the migrator role) after the migrations.

serve and worker read HOOK_DATABASE_URL, each with its own database login;
migrate reads HOOK_MIGRATOR_DATABASE_URL. .env.example lists every setting.";

/// The log filter names the library. Under this program's own name, nothing it
/// says would pass.
const LOG: &str = "silicon_hook::server";

fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    let mut args = std::env::args().skip(1);
    let command = args.next();
    if command.as_deref() == Some("link-identities") {
        let args = args.collect::<Vec<_>>();
        if args
            .iter()
            .any(|arg| matches!(arg.as_str(), "--help" | "-h"))
        {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        return match runtime::build(2)
            .map_err(anyhow::Error::from)
            .and_then(|runtime| runtime.block_on(link(&args)))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error:#}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next().is_some() {
        eprintln!("hook-server takes one command\n\n{HELP}");
        return ExitCode::from(2);
    }
    let result = match command.as_deref() {
        Some("serve") => serve(),
        Some("worker") => clean_up(),
        Some("migrate") => migrate(),
        Some("help" | "--help" | "-h") => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // One line in the log, like everything else. When the settings are
            // wrong nothing is logged yet, and a filter may leave errors out:
            // then it goes to the error output, so it is never lost.
            if tracing::enabled!(target: LOG, tracing::Level::ERROR) {
                tracing::error!(target: LOG, error = %format!("{error:#}"), "hook-server failed");
            } else {
                eprintln!("hook-server failed: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}

fn serve() -> anyhow::Result<()> {
    let settings = ApiSettings::from_env()?;
    logging::init(&settings.process)?;
    if settings.process.environment.is_production() {
        settings.require_named_proxies()?;
    }
    let login = login_rule(&settings.process);
    runtime::build(settings.process.threads)?.block_on(api::serve(settings, login))
}

fn clean_up() -> anyhow::Result<()> {
    let settings = WorkerProcessSettings::from_env()?;
    logging::init(&settings.process)?;
    let login = login_rule(&settings.process);
    runtime::build(settings.process.threads)?.block_on(worker::serve(settings, login))
}

fn migrate() -> anyhow::Result<()> {
    let settings = MigrationSettings::from_env()?;
    logging::init(&settings.process)?;
    runtime::build(settings.process.threads)?.block_on(async {
        let pool = postgres::connect(&settings.database, "hook-server-migrate")
            .await
            .context("Hook cannot connect to its database")?;
        if settings.process.environment.is_production()
            && let Some(reason) = PostgresStore::new(pool.clone())
                .excess_migrator_rights()
                .await?
        {
            tracing::warn!(target: LOG, "{reason}: a login that only owns this database is enough to migrate");
        }
        let outcome = migrate_and_grant(&pool, &settings.roles).await?;
        pool.close().await;
        match outcome {
            MigrationOutcome::Applied => tracing::info!(
                target: LOG,
                api_role = settings.roles.api,
                worker_role = settings.roles.worker,
                "the database is up to date and the runtime grants are applied"
            ),
            MigrationOutcome::NewerDatabase => tracing::info!(
                target: LOG,
                "a newer version already migrated this database; it fits this version and nothing was changed"
            ),
        }
        Ok(())
    })
}

/// Only production has logins to get wrong; a developer uses one for everything.
const fn login_rule(process: &ProcessSettings) -> LoginRule {
    if process.environment.is_production() {
        LoginRule::Refuse
    } else {
        LoginRule::Warn
    }
}

async fn link(args: &[String]) -> anyhow::Result<()> {
    let mut file = None;
    let mut dry_run = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--file" => {
                file = Some(PathBuf::from(rest.next().context(
                    "--file needs a path: hook-server link-identities --file mapping.csv",
                )?));
            }
            "--dry-run" => dry_run = true,
            other => anyhow::bail!(
                "unknown option `{other}` for link-identities; it takes --file PATH and --dry-run"
            ),
        }
    }
    let file = file.context(
        "link-identities needs --file PATH (a CSV with the header iam_public_id,accounts_uuid)",
    )?;
    let bytes = std::fs::read(&file)
        .with_context(|| format!("could not read the mapping file {}", file.display()))?;
    let mapping = parse_mapping(&bytes).map_err(|errors| anyhow::anyhow!("{errors}"))?;
    verify_mapping_accounts(&mapping).await?;
    let settings = MigrationSettings::from_env()?;
    logging::init(&settings.process)?;
    let pool = postgres::connect(&settings.database, "hook-server-link").await?;
    let report = link_identities(&pool, &mapping, dry_run)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    pool.close().await;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn verify_mapping_accounts(mapping: &IdentityMapping) -> anyhow::Result<()> {
    if mapping.rows.iter().all(|row| row.accounts_uuid.is_none()) {
        return Ok(());
    }
    let secret = std::env::var("HOOK_APP_SECRET")
        .context("link-identities requires HOOK_APP_SECRET to verify the mapped accounts before changing ownership")?;
    let url = silicon_hook::config::accounts_backend_from_env()?;
    let client = silicon_accounts_client::AccountsClient::builder()
        .base_url(url)
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let app_id = std::env::var("HOOK_APP_ID").unwrap_or_else(|_| "hook".to_owned());
    let app = client.as_app(app_id, secret);
    for row in &mapping.rows {
        let Some(uuid) = &row.accounts_uuid else {
            continue;
        };
        let account = app.lookup(uuid.as_str()).await.with_context(|| {
            format!(
                "could not verify {} -> {uuid}; no identity links were changed",
                row.iam_public_id
            )
        })?;
        anyhow::ensure!(
            account.uuid == uuid.as_str(),
            "Silicon Accounts returned a different uuid for {uuid}"
        );
        anyhow::ensure!(
            account.kind.as_str() == row.iam_public_id.kind().as_str(),
            "{} cannot be linked to {uuid}: that account is a {}",
            row.iam_public_id,
            account.kind.as_str()
        );
        anyhow::ensure!(
            account.status == "active",
            "{uuid} is {}; only active accounts may receive identity links",
            account.status
        );
    }
    Ok(())
}
