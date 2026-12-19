use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use crate::config::{AccountConfig, SyncConfig};
use crate::db::{FolderRow, MessageRow, OutboxOpKind, Store};
use crate::mime::build_rfc822;
use crate::secrets::AccountSecrets;
use crate::zoho::{ZohoClient, ZohoFolder};

#[derive(Clone)]
pub struct AccountRuntime {
    pub config: AccountConfig,
    pub bridge_password: String,
    pub zoho: ZohoClient,
    pub notify_tx: broadcast::Sender<String>,
}

#[derive(Clone)]
pub struct BridgeState {
    pub store: Store,
    pub sync_cfg: SyncConfig,
    pub accounts: Arc<HashMap<String, AccountRuntime>>,
}

impl BridgeState {
    pub fn new(
        store: Store,
        sync_cfg: SyncConfig,
        loaded: Vec<(AccountConfig, AccountSecrets)>,
    ) -> Self {
        let mut map = HashMap::new();
        for (cfg, secrets) in loaded {
            let zoho = ZohoClient::new(
                cfg.dc.clone(),
                cfg.account_id.clone(),
                cfg.client_id.clone(),
                secrets.client_secret,
                secrets.refresh_token,
            );
            let (notify_tx, _) = broadcast::channel(64);
            let key = cfg.email.to_lowercase();
            map.insert(
                key,
                AccountRuntime {
                    config: cfg,
                    bridge_password: secrets.bridge_password,
                    zoho,
                    notify_tx,
                },
            );
        }
        Self {
            store,
            sync_cfg,
            accounts: Arc::new(map),
        }
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Option<AccountRuntime> {
        let rt = self.accounts.get(&username.to_lowercase())?;
        if rt.bridge_password == password {
            Some(rt.clone())
        } else {
            None
        }
    }

    pub async fn ensure_message_raw(
        &self,
        rt: &AccountRuntime,
        folder: &FolderRow,
        msg: &MessageRow,
    ) -> Result<Vec<u8>> {
        if let Some(raw) = &msg.raw_rfc822 {
            return Ok(raw.clone());
        }
        let content = rt
            .zoho
            .get_message_content(&folder.zoho_folder_id, &msg.zoho_message_id)
            .await
            .unwrap_or_default();

        let att_metas = rt
            .zoho
            .list_attachments(&folder.zoho_folder_id, &msg.zoho_message_id)
            .await
            .unwrap_or_default();
        let mut attachments = Vec::new();
        for meta in att_metas {
            if let Ok(bytes) = rt
                .zoho
                .download_attachment(
                    &folder.zoho_folder_id,
                    &msg.zoho_message_id,
                    &meta.attachment_id,
                )
                .await
            {
                attachments.push((meta.attachment_name, bytes));
            }
        }

        let raw = build_rfc822(
            &msg.from_addr,
            &msg.to_addr,
            &msg.cc_addr,
            &msg.subject,
            msg.received_ts,
            msg.message_id_header.as_deref(),
            &content,
            &attachments,
        );
        self.store.set_message_raw(folder.id, msg.uid, &raw)?;
        Ok(raw)
    }
}

pub fn spawn_sync_loops(state: BridgeState) {
    for rt in state.accounts.values().cloned() {
        let state_clone = state.clone();
        tokio::spawn(async move {
            let interval = Duration::from_secs(state_clone.sync_cfg.poll_interval_secs.max(10));
            loop {
                if let Err(e) = drain_outbox(&state_clone, &rt).await {
                    warn!(account = %rt.config.email, error = %e, "outbox drain failed");
                }
                match sync_account(&state_clone, &rt).await {
                    Ok(new_count) => {
                        let _ = state_clone.store.record_sync_result(
                            &rt.config.email,
                            Utc::now(),
                            None,
                        );
                        if new_count > 0 {
                            info!(account = %rt.config.email, new_messages = new_count, "sync completed");
                            let _ = rt.notify_tx.send("SYNC".to_string());
                        }
                    }
                    Err(e) => {
                        error!(account = %rt.config.email, error = %e, "sync failed");
                        let _ = state_clone.store.record_sync_result(
                            &rt.config.email,
                            Utc::now(),
                            Some(&e.to_string()),
                        );
                    }
                }
                tokio::time::sleep(interval).await;
            }
        });
    }
}

pub async fn drain_outbox(state: &BridgeState, rt: &AccountRuntime) -> Result<()> {
    let ops = state.store.pending_ops(&rt.config.email)?;
    for op_row in ops {
        let res = match &op_row.op {
            OutboxOpKind::SetSeen {
                zoho_message_id,
                seen,
            } => rt.zoho.set_seen(zoho_message_id, *seen).await,
            OutboxOpKind::SetFlagged {
                zoho_message_id,
                flagged,
            } => rt.zoho.set_flagged(zoho_message_id, *flagged).await,
            OutboxOpKind::MoveMessage {
                zoho_message_id,
                dest_zoho_folder_id,
            } => rt.zoho.move_message(zoho_message_id, dest_zoho_folder_id).await,
            OutboxOpKind::DeleteMessage {
                zoho_folder_id,
                zoho_message_id,
            } => rt.zoho.delete_message(zoho_folder_id, zoho_message_id).await,
            OutboxOpKind::CreateFolder { folder_name } => {
                rt.zoho.create_folder(folder_name).await.map(|_| ())
            }
        };

        match res {
            Ok(()) => {
                state.store.complete_op(op_row.id)?;
            }
            Err(e) => {
                warn!(account = %rt.config.email, op_id = op_row.id, error = %e, "outbox op failed");
                state.store.fail_op(op_row.id, &e.to_string(), 10)?;
            }
        }
    }
    Ok(())
}

pub async fn sync_account(state: &BridgeState, rt: &AccountRuntime) -> Result<usize> {
    let folders = rt.zoho.list_folders().await?;
    let mut new_total = 0usize;

    for zf in &folders {
        let (imap_name, special_use) = map_zoho_folder(zf);
        let folder = state.store.upsert_folder(
            &rt.config.email,
            &zf.folder_id,
            &zf.folder_name,
            &imap_name,
            special_use,
        )?;

        let page_size = state.sync_cfg.page_size.clamp(1, 200);
        let max_msgs = state.sync_cfg.initial_sync_limit;
        let mut start = 1usize;
        let mut fetched = 0usize;

        while fetched < max_msgs {
            let batch = rt
                .zoho
                .list_messages(&zf.folder_id, start, page_size)
                .await?;
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();
            for msg in batch {
                let is_draft = special_use == Some("\\Drafts");
                let (_uid, inserted) = state.store.upsert_message_meta(
                    &rt.config.email,
                    folder.id,
                    &msg.message_id,
                    None,
                    &msg.subject,
                    &msg.from_address,
                    &msg.to_address,
                    &msg.cc_address,
                    msg.received_epoch_secs(),
                    msg.size_bytes(),
                    msg.is_seen(),
                    msg.is_flagged(),
                    is_draft,
                )?;
                if inserted {
                    new_total += 1;
                }
            }
            fetched += batch_len;
            if batch_len < page_size {
                break;
            }
            start += batch_len;
        }
    }

    Ok(new_total)
}

fn map_zoho_folder(zf: &ZohoFolder) -> (String, Option<&'static str>) {
    let ft = zf.folder_type.as_deref().unwrap_or("").to_lowercase();
    let name_lower = zf.folder_name.to_lowercase();

    if ft == "inbox" || name_lower == "inbox" {
        return ("INBOX".to_string(), None);
    }
    if ft == "sent" || name_lower == "sent" {
        return ("Sent".to_string(), Some("\\Sent"));
    }
    if ft == "drafts" || name_lower == "drafts" {
        return ("Drafts".to_string(), Some("\\Drafts"));
    }
    if ft == "trash" || name_lower == "trash" {
        return ("Trash".to_string(), Some("\\Trash"));
    }
    if ft == "spam" || name_lower == "spam" || name_lower == "junk" {
        return ("Junk".to_string(), Some("\\Junk"));
    }
    if ft == "archive" || name_lower == "archive" {
        return ("Archive".to_string(), Some("\\Archive"));
    }

    let imap_name = zf
        .path
        .as_deref()
        .map(|p| p.trim_start_matches('/').to_string())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| zf.folder_name.clone());
    (imap_name, None)
}
