use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FolderRow {
    pub id: i64,
    pub account_email: String,
    pub zoho_folder_id: String,
    pub name: String,
    pub imap_name: String,
    pub special_use: Option<String>,
    pub uid_validity: u32,
    pub next_uid: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: i64,
    pub account_email: String,
    pub folder_id: i64,
    pub uid: u32,
    pub zoho_message_id: String,
    pub message_id_header: Option<String>,
    pub subject: String,
    pub from_addr: String,
    pub to_addr: String,
    pub cc_addr: String,
    pub received_ts: i64,
    pub size: usize,
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
    pub deleted: bool,
    pub draft: bool,
    pub raw_rfc822: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutboxOpKind {
    SetSeen {
        zoho_message_id: String,
        seen: bool,
    },
    SetFlagged {
        zoho_message_id: String,
        flagged: bool,
    },
    MoveMessage {
        zoho_message_id: String,
        dest_zoho_folder_id: String,
    },
    DeleteMessage {
        zoho_folder_id: String,
        zoho_message_id: String,
    },
    CreateFolder {
        folder_name: String,
    },
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OutboxOpRow {
    pub id: i64,
    pub account_email: String,
    pub op: OutboxOpKind,
    pub attempts: i64,
    pub status: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AccountSyncStatus {
    pub account_email: String,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
    pub folder_count: i64,
    pub message_count: i64,
    pub pending_ops: i64,
    pub dead_ops: i64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite db {}", path.display()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_email TEXT NOT NULL,
                zoho_folder_id TEXT NOT NULL,
                name TEXT NOT NULL,
                imap_name TEXT NOT NULL,
                special_use TEXT,
                uid_validity INTEGER NOT NULL,
                next_uid INTEGER NOT NULL DEFAULT 1,
                UNIQUE(account_email, zoho_folder_id),
                UNIQUE(account_email, imap_name)
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_email TEXT NOT NULL,
                folder_id INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
                uid INTEGER NOT NULL,
                zoho_message_id TEXT NOT NULL,
                message_id_header TEXT,
                subject TEXT NOT NULL DEFAULT '',
                from_addr TEXT NOT NULL DEFAULT '',
                to_addr TEXT NOT NULL DEFAULT '',
                cc_addr TEXT NOT NULL DEFAULT '',
                received_ts INTEGER NOT NULL DEFAULT 0,
                size INTEGER NOT NULL DEFAULT 0,
                seen INTEGER NOT NULL DEFAULT 0,
                flagged INTEGER NOT NULL DEFAULT 0,
                answered INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                draft INTEGER NOT NULL DEFAULT 0,
                raw_rfc822 BLOB,
                UNIQUE(folder_id, uid),
                UNIQUE(account_email, folder_id, zoho_message_id)
            );

            CREATE INDEX IF NOT EXISTS idx_messages_folder_uid ON messages(folder_id, uid);
            CREATE INDEX IF NOT EXISTS idx_messages_zoho_id ON messages(account_email, zoho_message_id);

            CREATE TABLE IF NOT EXISTS outbox_ops (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_email TEXT NOT NULL,
                op_json TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                last_error TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                account_email TEXT PRIMARY KEY,
                last_sync_at TEXT,
                last_error TEXT
            );
            ",
        )
        .context("failed to initialize sqlite schema")?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn upsert_folder(
        &self,
        account_email: &str,
        zoho_folder_id: &str,
        name: &str,
        imap_name: &str,
        special_use: Option<&str>,
    ) -> Result<FolderRow> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<FolderRow> = conn
            .query_row(
                "SELECT id, account_email, zoho_folder_id, name, imap_name, special_use, uid_validity, next_uid
                 FROM folders WHERE account_email = ?1 AND zoho_folder_id = ?2",
                params![account_email, zoho_folder_id],
                row_to_folder,
            )
            .optional()?;

        if let Some(mut f) = existing {
            if f.name != name || f.special_use.as_deref() != special_use {
                conn.execute(
                    "UPDATE folders SET name = ?1, special_use = ?2 WHERE id = ?3",
                    params![name, special_use, f.id],
                )?;
                f.name = name.to_string();
                f.special_use = special_use.map(str::to_string);
            }
            return Ok(f);
        }

        // Disambiguate if another zoho_folder_id already claimed this imap_name
        // (e.g. Zoho's built-in Spam -> Junk colliding with a custom Junk folder).
        let mut final_imap_name = imap_name.to_string();
        let mut suffix = 2u32;
        loop {
            let taken: Option<i64> = conn
                .query_row(
                    "SELECT id FROM folders WHERE account_email = ?1 AND lower(imap_name) = lower(?2)",
                    params![account_email, &final_imap_name],
                    |r| r.get(0),
                )
                .optional()?;
            if taken.is_none() {
                break;
            }
            final_imap_name = format!("{imap_name} ({suffix})");
            suffix += 1;
        }

        let uid_validity = (Utc::now().timestamp() & 0x7fff_ffff) as u32;
        let uid_validity = uid_validity.max(1);
        conn.execute(
            "INSERT INTO folders (account_email, zoho_folder_id, name, imap_name, special_use, uid_validity, next_uid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
            params![account_email, zoho_folder_id, name, &final_imap_name, special_use, uid_validity],
        )?;
        let id = conn.last_insert_rowid();
        Ok(FolderRow {
            id,
            account_email: account_email.to_string(),
            zoho_folder_id: zoho_folder_id.to_string(),
            name: name.to_string(),
            imap_name: final_imap_name,
            special_use: special_use.map(str::to_string),
            uid_validity,
            next_uid: 1,
        })
    }

    pub fn list_folders(&self, account_email: &str) -> Result<Vec<FolderRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, account_email, zoho_folder_id, name, imap_name, special_use, uid_validity, next_uid
             FROM folders WHERE account_email = ?1 ORDER BY CASE WHEN imap_name = 'INBOX' THEN 0 ELSE 1 END, imap_name",
        )?;
        let rows = stmt
            .query_map(params![account_email], row_to_folder)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_folder_by_imap_name(
        &self,
        account_email: &str,
        imap_name: &str,
    ) -> Result<Option<FolderRow>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT id, account_email, zoho_folder_id, name, imap_name, special_use, uid_validity, next_uid
                 FROM folders WHERE account_email = ?1 AND lower(imap_name) = lower(?2)",
                params![account_email, imap_name],
                row_to_folder,
            )
            .optional()?;
        Ok(row)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_message_meta(
        &self,
        account_email: &str,
        folder_id: i64,
        zoho_message_id: &str,
        message_id_header: Option<&str>,
        subject: &str,
        from_addr: &str,
        to_addr: &str,
        cc_addr: &str,
        received_ts: i64,
        size: usize,
        seen: bool,
        flagged: bool,
        draft: bool,
    ) -> Result<(u32, bool)> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<(i64, u32)> = conn
            .query_row(
                "SELECT id, uid FROM messages WHERE account_email = ?1 AND folder_id = ?2 AND zoho_message_id = ?3",
                params![account_email, folder_id, zoho_message_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((id, uid)) = existing {
            conn.execute(
                "UPDATE messages SET seen = ?1, flagged = ?2, subject = ?3, from_addr = ?4, to_addr = ?5, cc_addr = ?6, received_ts = ?7, size = CASE WHEN raw_rfc822 IS NULL THEN ?8 ELSE size END
                 WHERE id = ?9",
                params![
                    seen as i32,
                    flagged as i32,
                    subject,
                    from_addr,
                    to_addr,
                    cc_addr,
                    received_ts,
                    size as i64,
                    id
                ],
            )?;
            return Ok((uid, false));
        }

        let next_uid: u32 = conn.query_row(
            "SELECT next_uid FROM folders WHERE id = ?1",
            params![folder_id],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE folders SET next_uid = ?1 WHERE id = ?2",
            params![next_uid + 1, folder_id],
        )?;
        conn.execute(
            "INSERT INTO messages (account_email, folder_id, uid, zoho_message_id, message_id_header, subject, from_addr, to_addr, cc_addr, received_ts, size, seen, flagged, draft)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                account_email,
                folder_id,
                next_uid,
                zoho_message_id,
                message_id_header,
                subject,
                from_addr,
                to_addr,
                cc_addr,
                received_ts,
                size as i64,
                seen as i32,
                flagged as i32,
                draft as i32
            ],
        )?;
        Ok((next_uid, true))
    }

    pub fn set_message_raw(&self, folder_id: i64, uid: u32, raw: &[u8]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE messages SET raw_rfc822 = ?1, size = ?2 WHERE folder_id = ?3 AND uid = ?4",
            params![raw, raw.len() as i64, folder_id, uid],
        )?;
        Ok(())
    }

    pub fn list_messages(&self, folder_id: i64) -> Result<Vec<MessageRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, account_email, folder_id, uid, zoho_message_id, message_id_header, subject, from_addr, to_addr, cc_addr, received_ts, size, seen, flagged, answered, deleted, draft, raw_rfc822
             FROM messages WHERE folder_id = ?1 ORDER BY uid ASC",
        )?;
        let rows = stmt
            .query_map(params![folder_id], row_to_message)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_flags(
        &self,
        folder_id: i64,
        uid: u32,
        seen: Option<bool>,
        flagged: Option<bool>,
        answered: Option<bool>,
        deleted: Option<bool>,
        draft: Option<bool>,
    ) -> Result<Option<MessageRow>> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<MessageRow> = conn
            .query_row(
                "SELECT id, account_email, folder_id, uid, zoho_message_id, message_id_header, subject, from_addr, to_addr, cc_addr, received_ts, size, seen, flagged, answered, deleted, draft, raw_rfc822
                 FROM messages WHERE folder_id = ?1 AND uid = ?2",
                params![folder_id, uid],
                row_to_message,
            )
            .optional()?;
        let Some(mut msg) = existing else {
            return Ok(None);
        };
        if let Some(v) = seen {
            msg.seen = v;
        }
        if let Some(v) = flagged {
            msg.flagged = v;
        }
        if let Some(v) = answered {
            msg.answered = v;
        }
        if let Some(v) = deleted {
            msg.deleted = v;
        }
        if let Some(v) = draft {
            msg.draft = v;
        }
        conn.execute(
            "UPDATE messages SET seen = ?1, flagged = ?2, answered = ?3, deleted = ?4, draft = ?5 WHERE id = ?6",
            params![
                msg.seen as i32,
                msg.flagged as i32,
                msg.answered as i32,
                msg.deleted as i32,
                msg.draft as i32,
                msg.id
            ],
        )?;
        Ok(Some(msg))
    }

    pub fn move_message_local(
        &self,
        src_folder_id: i64,
        uid: u32,
        dest_folder_id: i64,
    ) -> Result<Option<(MessageRow, u32)>> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<MessageRow> = conn
            .query_row(
                "SELECT id, account_email, folder_id, uid, zoho_message_id, message_id_header, subject, from_addr, to_addr, cc_addr, received_ts, size, seen, flagged, answered, deleted, draft, raw_rfc822
                 FROM messages WHERE folder_id = ?1 AND uid = ?2",
                params![src_folder_id, uid],
                row_to_message,
            )
            .optional()?;
        let Some(msg) = existing else {
            return Ok(None);
        };

        let next_uid: u32 = conn.query_row(
            "SELECT next_uid FROM folders WHERE id = ?1",
            params![dest_folder_id],
            |r| r.get(0),
        )?;
        conn.execute(
            "UPDATE folders SET next_uid = ?1 WHERE id = ?2",
            params![next_uid + 1, dest_folder_id],
        )?;
        conn.execute(
            "UPDATE messages SET folder_id = ?1, uid = ?2 WHERE id = ?3",
            params![dest_folder_id, next_uid, msg.id],
        )?;
        Ok(Some((msg, next_uid)))
    }

    pub fn expunge_deleted(&self, folder_id: i64) -> Result<Vec<MessageRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, account_email, folder_id, uid, zoho_message_id, message_id_header, subject, from_addr, to_addr, cc_addr, received_ts, size, seen, flagged, answered, deleted, draft, raw_rfc822
             FROM messages WHERE folder_id = ?1 AND deleted = 1 ORDER BY uid ASC",
        )?;
        let deleted = stmt
            .query_map(params![folder_id], row_to_message)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        conn.execute(
            "DELETE FROM messages WHERE folder_id = ?1 AND deleted = 1",
            params![folder_id],
        )?;
        Ok(deleted)
    }

    pub fn enqueue_op(&self, account_email: &str, op: &OutboxOpKind) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(op)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO outbox_ops (account_email, op_json, attempts, status, created_at)
             VALUES (?1, ?2, 0, 'pending', ?3)",
            params![account_email, json, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn pending_ops(&self, account_email: &str) -> Result<Vec<OutboxOpRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, account_email, op_json, attempts, status, last_error
             FROM outbox_ops WHERE account_email = ?1 AND status = 'pending' ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map(params![account_email], |r| {
                let op_json: String = r.get(2)?;
                let op: OutboxOpKind = serde_json::from_str(&op_json).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
                Ok(OutboxOpRow {
                    id: r.get(0)?,
                    account_email: r.get(1)?,
                    op,
                    attempts: r.get(3)?,
                    status: r.get(4)?,
                    last_error: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn complete_op(&self, id: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM outbox_ops WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn fail_op(&self, id: i64, err: &str, max_attempts: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE outbox_ops
             SET attempts = attempts + 1,
                 last_error = ?1,
                 status = CASE WHEN attempts + 1 >= ?2 THEN 'dead' ELSE 'pending' END
             WHERE id = ?3",
            params![err, max_attempts, id],
        )?;
        Ok(())
    }

    pub fn record_sync_result(
        &self,
        account_email: &str,
        at: DateTime<Utc>,
        err: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sync_state (account_email, last_sync_at, last_error)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(account_email) DO UPDATE SET last_sync_at = excluded.last_sync_at, last_error = excluded.last_error",
            params![account_email, at.to_rfc3339(), err],
        )?;
        Ok(())
    }

    pub fn account_status(&self, account_email: &str) -> Result<AccountSyncStatus> {
        let conn = self.conn.lock().unwrap();
        let (last_sync_at, last_error): (Option<String>, Option<String>) = conn
            .query_row(
                "SELECT last_sync_at, last_error FROM sync_state WHERE account_email = ?1",
                params![account_email],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((None, None));

        let folder_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM folders WHERE account_email = ?1",
            params![account_email],
            |r| r.get(0),
        )?;
        let message_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE account_email = ?1",
            params![account_email],
            |r| r.get(0),
        )?;
        let pending_ops: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbox_ops WHERE account_email = ?1 AND status = 'pending'",
            params![account_email],
            |r| r.get(0),
        )?;
        let dead_ops: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbox_ops WHERE account_email = ?1 AND status = 'dead'",
            params![account_email],
            |r| r.get(0),
        )?;

        Ok(AccountSyncStatus {
            account_email: account_email.to_string(),
            last_sync_at,
            last_error,
            folder_count,
            message_count,
            pending_ops,
            dead_ops,
        })
    }
}

fn row_to_folder(r: &rusqlite::Row<'_>) -> rusqlite::Result<FolderRow> {
    Ok(FolderRow {
        id: r.get(0)?,
        account_email: r.get(1)?,
        zoho_folder_id: r.get(2)?,
        name: r.get(3)?,
        imap_name: r.get(4)?,
        special_use: r.get(5)?,
        uid_validity: r.get(6)?,
        next_uid: r.get(7)?,
    })
}

fn row_to_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        id: r.get(0)?,
        account_email: r.get(1)?,
        folder_id: r.get(2)?,
        uid: r.get(3)?,
        zoho_message_id: r.get(4)?,
        message_id_header: r.get(5)?,
        subject: r.get(6)?,
        from_addr: r.get(7)?,
        to_addr: r.get(8)?,
        cc_addr: r.get(9)?,
        received_ts: r.get(10)?,
        size: r.get::<_, i64>(11)? as usize,
        seen: r.get::<_, i32>(12)? != 0,
        flagged: r.get::<_, i32>(13)? != 0,
        answered: r.get::<_, i32>(14)? != 0,
        deleted: r.get::<_, i32>(15)? != 0,
        draft: r.get::<_, i32>(16)? != 0,
        raw_rfc822: r.get(17)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn folder_and_message_uid_stability() {
        let dir = tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db")).unwrap();

        let inbox = store
            .upsert_folder("user@zoho.com", "1001", "Inbox", "INBOX", None)
            .unwrap();
        assert_eq!(inbox.imap_name, "INBOX");

        let (uid1, inserted1) = store
            .upsert_message_meta(
                "user@zoho.com",
                inbox.id,
                "zmsg-1",
                Some("<1@example.com>"),
                "Hello",
                "a@b.com",
                "user@zoho.com",
                "",
                1700000000,
                120,
                false,
                false,
                false,
            )
            .unwrap();
        assert_eq!(uid1, 1);
        assert!(inserted1);

        let (uid1_again, inserted2) = store
            .upsert_message_meta(
                "user@zoho.com",
                inbox.id,
                "zmsg-1",
                Some("<1@example.com>"),
                "Hello",
                "a@b.com",
                "user@zoho.com",
                "",
                1700000000,
                120,
                true,
                true,
                false,
            )
            .unwrap();
        assert_eq!(uid1_again, 1);
        assert!(!inserted2);

        let msgs = store.list_messages(inbox.id).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].seen);
        assert!(msgs[0].flagged);
    }
}
