mod cli;
mod config;
mod db;
mod imap;
mod mime;
mod secrets;
mod smtp;
mod sync;
mod tls;
mod zoho;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("zohobr=info")),
        )
        .init();

    let cli = cli::Cli::parse();
    cli::run(cli).await
}
