use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use rand::Rng;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

use crate::config::{AccountConfig, Config};
use crate::db::Store;
use crate::imap::run_imap_server;
use crate::secrets::{
    AccountSecrets, delete_account_secrets, load_account_secrets, store_account_secrets,
};
use crate::smtp::run_smtp_server;
use crate::sync::{BridgeState, spawn_sync_loops};
use crate::tls::build_tls_acceptor;
use crate::zoho::{exchange_auth_code, fetch_accounts_with_token, oauth_authorize_url};

#[derive(Debug, Parser)]
#[command(name = "zohobr", version, about = "Local IMAP/SMTP bridge for Zoho Mail")]
pub struct Cli {
    /// Path to config.toml (defaults to ~/.config/zohobr/config.toml)
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the IMAP and SMTP bridge daemon
    Serve,
    /// Manage Zoho Mail accounts
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Show sync status for all configured accounts
    Status,
}

#[derive(Debug, Subcommand)]
pub enum AccountAction {
    /// Add a Zoho account via browser OAuth (or --self-client code)
    Add {
        /// Zoho datacenter suffix (com, eu, in, com.au, jp, sa, ca, cn)
        #[arg(long, default_value = "com")]
        dc: String,
        /// Zoho OAuth Client ID
        #[arg(long)]
        client_id: Option<String>,
        /// Zoho OAuth Client Secret
        #[arg(long)]
        client_secret: Option<String>,
        /// Local callback port for automatic browser OAuth
        #[arg(long, default_value_t = 8765)]
        callback_port: u16,
        /// Use Zoho Self Client one-time code instead of browser redirect
        #[arg(long)]
        self_client: bool,
        /// Local bridge password for IMAP/SMTP clients (auto-generated if omitted)
        #[arg(long)]
        bridge_password: Option<String>,
    },
    /// List configured accounts
    List,
    /// Remove an account and delete its keyring secrets
    Remove {
        /// Email address of the account to remove
        email: String,
    },
}

pub async fn run(cli: Cli) -> Result<()> {
    let config_path = cli.config.unwrap_or_else(Config::default_config_path);
    match cli.command {
        Commands::Serve => cmd_serve(&config_path).await,
        Commands::Account { action } => match action {
            AccountAction::Add {
                dc,
                client_id,
                client_secret,
                callback_port,
                self_client,
                bridge_password,
            } => {
                cmd_account_add(
                    &config_path,
                    &dc,
                    client_id,
                    client_secret,
                    callback_port,
                    self_client,
                    bridge_password,
                )
                .await
            }
            AccountAction::List => cmd_account_list(&config_path),
            AccountAction::Remove { email } => cmd_account_remove(&config_path, &email),
        },
        Commands::Status => cmd_status(&config_path),
    }
}

async fn cmd_serve(config_path: &PathBuf) -> Result<()> {
    let cfg = Config::load(config_path)?;
    if cfg.accounts.is_empty() {
        bail!(
            "no accounts configured in {}. Run `zohobr account add` first.",
            config_path.display()
        );
    }

    let mut loaded = Vec::with_capacity(cfg.accounts.len());
    for acc in &cfg.accounts {
        let secrets = load_account_secrets(acc)
            .with_context(|| format!("failed to load secrets for {}", acc.email))?;
        loaded.push((acc.clone(), secrets));
    }

    let store = Store::open(&cfg.db_path())?;
    let tls = build_tls_acceptor(&cfg.tls, &cfg.data_dir())?;
    let state = BridgeState::new(store, cfg.sync.clone(), loaded);

    spawn_sync_loops(state.clone());

    let imap_addr: SocketAddr = format!("{}:{}", cfg.server.bind, cfg.server.imap_port)
        .parse()
        .context("invalid IMAP bind address")?;
    let smtp_addr: SocketAddr = format!("{}:{}", cfg.server.bind, cfg.server.smtp_port)
        .parse()
        .context("invalid SMTP bind address")?;

    tokio::try_join!(
        run_imap_server(imap_addr, state.clone(), tls.clone()),
        run_smtp_server(smtp_addr, state, tls),
    )?;
    Ok(())
}

async fn cmd_account_add(
    config_path: &PathBuf,
    dc: &str,
    client_id: Option<String>,
    client_secret: Option<String>,
    callback_port: u16,
    self_client: bool,
    bridge_password: Option<String>,
) -> Result<()> {
    let client_id = match client_id {
        Some(v) => v,
        None => prompt("Zoho OAuth Client ID: ")?,
    };
    let client_secret = match client_secret {
        Some(v) => v,
        None => prompt("Zoho OAuth Client Secret: ")?,
    };

    let tokens = if self_client {
        println!(
            "In Zoho API Console -> Self Client, generate a code with scopes:\n  {}",
            crate::zoho::OAUTH_SCOPES
        );
        let code = prompt("Paste one-time authorization code: ")?;
        exchange_auth_code(dc, &client_id, &client_secret, &code, None).await?
    } else {
        let redirect_uri = format!("http://127.0.0.1:{callback_port}/callback");
        let auth_url = oauth_authorize_url(dc, &client_id, &redirect_uri);
        let listener = TcpListener::bind(("127.0.0.1", callback_port))
            .await
            .with_context(|| format!("failed to bind OAuth callback on 127.0.0.1:{callback_port}"))?;

        println!("Opening browser for Zoho OAuth consent...");
        println!("If the browser does not open automatically, visit:\n  {auth_url}");
        let _ = open_browser(&auth_url);

        let code = wait_for_oauth_callback(listener).await?;
        exchange_auth_code(dc, &client_id, &client_secret, &code, Some(&redirect_uri)).await?
    };

    let accounts = fetch_accounts_with_token(dc, &tokens.access_token).await?;
    let chosen = accounts
        .first()
        .ok_or_else(|| anyhow!("Zoho returned no mail accounts for this token"))?;
    let email = chosen
        .email()
        .ok_or_else(|| anyhow!("Zoho account missing email address"))?
        .to_string();

    let bridge_password = bridge_password.unwrap_or_else(generate_password);

    store_account_secrets(
        &email,
        &AccountSecrets {
            client_secret,
            refresh_token: tokens.refresh_token,
            bridge_password: bridge_password.clone(),
        },
    )?;

    let mut cfg = Config::load(config_path)?;
    cfg.upsert_account(AccountConfig {
        email: email.clone(),
        dc: dc.to_string(),
        account_id: chosen.account_id.clone(),
        client_id,
        client_secret_file: None,
        refresh_token_file: None,
        bridge_password_file: None,
    });
    cfg.save(config_path)?;

    println!("\nAccount added successfully!");
    println!("  Email / Username : {email}");
    println!("  Zoho Account ID  : {}", chosen.account_id);
    println!("  Bridge Password  : {bridge_password}");
    println!(
        "  IMAP             : {}:{} (STARTTLS or plain on loopback)",
        cfg.server.bind, cfg.server.imap_port
    );
    println!(
        "  SMTP             : {}:{} (STARTTLS or plain on loopback)",
        cfg.server.bind, cfg.server.smtp_port
    );
    println!("  Config saved to  : {}", config_path.display());
    println!("  Secrets stored in: OS keyring (service: zohobr)");
    Ok(())
}

fn cmd_account_list(config_path: &PathBuf) -> Result<()> {
    let cfg = Config::load(config_path)?;
    if cfg.accounts.is_empty() {
        println!("No accounts configured.");
        return Ok(());
    }
    for acc in &cfg.accounts {
        println!("{}  (dc={}, account_id={})", acc.email, acc.dc, acc.account_id);
    }
    Ok(())
}

fn cmd_account_remove(config_path: &PathBuf, email: &str) -> Result<()> {
    let mut cfg = Config::load(config_path)?;
    if !cfg.remove_account(email) {
        bail!("account {email} not found in {}", config_path.display());
    }
    cfg.save(config_path)?;
    delete_account_secrets(email)?;
    println!("Removed account {email} and deleted its keyring secrets.");
    Ok(())
}

fn cmd_status(config_path: &PathBuf) -> Result<()> {
    let cfg = Config::load(config_path)?;
    if cfg.accounts.is_empty() {
        println!("No accounts configured.");
        return Ok(());
    }
    let store = Store::open(&cfg.db_path())?;
    for acc in &cfg.accounts {
        let st = store.account_status(&acc.email)?;
        println!("Account: {}", st.account_email);
        println!(
            "  Last sync   : {}",
            st.last_sync_at.as_deref().unwrap_or("never")
        );
        if let Some(err) = st.last_error {
            println!("  Last error  : {err}");
        }
        println!("  Folders     : {}", st.folder_count);
        println!("  Messages    : {}", st.message_count);
        println!(
            "  Outbox ops  : {} pending, {} dead",
            st.pending_ops, st.dead_ops
        );
    }
    Ok(())
}

async fn wait_for_oauth_callback(listener: TcpListener) -> Result<String> {
    let (stream, _) = listener.accept().await?;
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await?;

    let path = request_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("malformed HTTP callback request"))?;
    let parsed = Url::parse(&format!("http://127.0.0.1{path}"))?;
    let code = parsed
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned());

    let (status_line, body) = if code.is_some() {
        (
            "HTTP/1.1 200 OK",
            "<html><body><h2>zohobr authorized!</h2><p>You can close this tab and return to your terminal.</p></body></html>",
        )
    } else {
        (
            "HTTP/1.1 400 Bad Request",
            "<html><body><h2>Authorization failed</h2><p>Missing ?code parameter.</p></body></html>",
        )
    };
    let resp = format!(
        "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    reader.get_mut().write_all(resp.as_bytes()).await?;
    reader.get_mut().flush().await?;

    code.ok_or_else(|| anyhow!("OAuth callback did not contain a `code` parameter"))
}

fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    cmd.spawn()?;
    Ok(())
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn generate_password() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..24)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}
