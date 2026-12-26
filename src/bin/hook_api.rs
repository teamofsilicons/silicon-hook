//! Silicon Hook HTTP API process.

use silicon_hook::{api, config::ApiSettings, health::LoginRule, logging};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let settings = ApiSettings::from_env()?;
    logging::init(&settings.process)?;
    api::serve(settings, LoginRule::Warn).await
}
