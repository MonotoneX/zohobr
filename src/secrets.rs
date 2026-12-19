use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use keyring::Entry;

use crate::config::AccountConfig;

const SERVICE_NAME: &str = "zohobr";

#[derive(Debug, Clone)]
pub struct AccountSecrets {
    pub client_secret: String,
    pub refresh_token: String,
    pub bridge_password: String,
}

fn key_name(email: &str, field: &str) -> String {
    format!("{}:{}", email.to_lowercase(), field)
}

fn read_secret_file(path: &Path) -> Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read secret file {}", path.display()))?;
    Ok(raw.trim().to_string())
}

fn get_keyring_secret(email: &str, field: &str) -> Result<String> {
    let entry = Entry::new(SERVICE_NAME, &key_name(email, field))
        .context("failed to initialize keyring entry")?;
    entry
        .get_password()
        .map_err(|e| anyhow!("keyring lookup failed for {email}/{field}: {e}"))
}

fn set_keyring_secret(email: &str, field: &str, value: &str) -> Result<()> {
    let entry = Entry::new(SERVICE_NAME, &key_name(email, field))
        .context("failed to initialize keyring entry")?;
    entry
        .set_password(value)
        .map_err(|e| anyhow!("failed to store {email}/{field} in keyring: {e}"))
}

fn delete_keyring_secret(email: &str, field: &str) -> Result<()> {
    let entry = Entry::new(SERVICE_NAME, &key_name(email, field))
        .context("failed to initialize keyring entry")?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(anyhow!(
            "failed to delete {email}/{field} from keyring: {e}"
        )),
    }
}

pub fn load_account_secrets(account: &AccountConfig) -> Result<AccountSecrets> {
    let client_secret = match &account.client_secret_file {
        Some(path) => read_secret_file(path)?,
        None => get_keyring_secret(&account.email, "client_secret")?,
    };
    let refresh_token = match &account.refresh_token_file {
        Some(path) => read_secret_file(path)?,
        None => get_keyring_secret(&account.email, "refresh_token")?,
    };
    let bridge_password = match &account.bridge_password_file {
        Some(path) => read_secret_file(path)?,
        None => get_keyring_secret(&account.email, "bridge_password")?,
    };

    Ok(AccountSecrets {
        client_secret,
        refresh_token,
        bridge_password,
    })
}

pub fn store_account_secrets(email: &str, secrets: &AccountSecrets) -> Result<()> {
    set_keyring_secret(email, "client_secret", &secrets.client_secret)?;
    set_keyring_secret(email, "refresh_token", &secrets.refresh_token)?;
    set_keyring_secret(email, "bridge_password", &secrets.bridge_password)?;
    Ok(())
}

pub fn delete_account_secrets(email: &str) -> Result<()> {
    delete_keyring_secret(email, "client_secret")?;
    delete_keyring_secret(email, "refresh_token")?;
    delete_keyring_secret(email, "bridge_password")?;
    Ok(())
}
