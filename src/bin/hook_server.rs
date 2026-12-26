//! Every Hook server program in one: the HTTP API, the retention worker and the
//! database migration. This is the program in the container image.

use std::process::ExitCode;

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

serve and worker read HOOK_DATABASE_URL, each with its own database login;
migrate reads HOOK_MIGRATOR_DATABASE_URL. .env.example lists every setting.";

/// The log filter names the library. Under this program's own name, nothing it
/// says would pass.
const LOG: &str = "silicon_hook::server";

fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    let mut args = std::env::args().skip(1);
    let command = args.next();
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
