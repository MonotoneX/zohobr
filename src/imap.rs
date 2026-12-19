use std::net::SocketAddr;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::db::{FolderRow, MessageRow, OutboxOpKind};
use crate::mime::parse_outbound_rfc822;
use crate::sync::{AccountRuntime, BridgeState};

pub async fn run_imap_server(
    addr: SocketAddr,
    state: BridgeState,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, "IMAP server listening");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_imap_tcp(stream, state, tls).await {
                warn!(%peer, error = %e, "IMAP session ended with error");
            }
        });
    }
}

async fn handle_imap_tcp(
    stream: TcpStream,
    state: BridgeState,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    write_line(
        reader.get_mut(),
        "* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN IDLE MOVE UIDPLUS SPECIAL-USE] zohobr IMAP ready",
    )
    .await?;

    let mut session = ImapSession::default();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(3, ' ').collect();
        if parts.len() >= 2 && parts[1].eq_ignore_ascii_case("STARTTLS") {
            let tag = parts[0];
            if let Some(acceptor) = tls.clone() {
                write_line(reader.get_mut(), &format!("{tag} OK Begin TLS negotiation now")).await?;
                let tcp = reader.into_inner();
                let tls_stream = acceptor.accept(tcp).await?;
                return handle_imap_stream(tls_stream, state, session, true).await;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO TLS not available")).await?;
                continue;
            }
        }

        if handle_imap_command(&mut reader, &state, &mut session, trimmed, tls.is_some()).await? {
            return Ok(());
        }
    }
}

async fn handle_imap_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    state: BridgeState,
    mut session: ImapSession,
    is_tls: bool,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        if handle_imap_command(&mut reader, &state, &mut session, trimmed, !is_tls).await? {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct ImapSession {
    authed: Option<AccountRuntime>,
    selected: Option<FolderRow>,
    read_only: bool,
}

async fn handle_imap_command<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &mut ImapSession,
    line: &str,
    offer_starttls: bool,
) -> Result<bool> {
    let mut parts = line.splitn(3, ' ');
    let Some(tag) = parts.next() else {
        return Ok(false);
    };
    let Some(cmd_raw) = parts.next() else {
        write_line(reader.get_mut(), &format!("{tag} BAD Missing command")).await?;
        return Ok(false);
    };
    let rest = parts.next().unwrap_or("");
    let cmd = cmd_raw.to_ascii_uppercase();
    if cmd != "LOGIN" && cmd != "AUTHENTICATE" {
        debug!(tag, cmd = %cmd, rest, "IMAP <<<");
    } else {
        debug!(tag, cmd = %cmd, "IMAP <<< (redacted)");
    }

    match cmd.as_str() {
        "CAPABILITY" => {
            let caps = if offer_starttls {
                "IMAP4rev1 STARTTLS AUTH=PLAIN IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID"
            } else {
                "IMAP4rev1 AUTH=PLAIN IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID"
            };
            write_line(reader.get_mut(), &format!("* CAPABILITY {caps}")).await?;
            write_line(reader.get_mut(), &format!("{tag} OK CAPABILITY completed")).await?;
        }
        "NAMESPACE" => {
            write_line(reader.get_mut(), "* NAMESPACE ((\"\" \"/\")) NIL NIL").await?;
            write_line(reader.get_mut(), &format!("{tag} OK NAMESPACE completed")).await?;
        }
        "ID" => {
            write_line(reader.get_mut(), "* ID (\"name\" \"zohobr\" \"version\" \"0.1.0\")").await?;
            write_line(reader.get_mut(), &format!("{tag} OK ID completed")).await?;
        }
        "NOOP" => {
            if let Some(folder) = &session.selected {
                let msgs = state.store.list_messages(folder.id)?;
                write_line(reader.get_mut(), &format!("* {} EXISTS", msgs.len())).await?;
            }
            write_line(reader.get_mut(), &format!("{tag} OK NOOP completed")).await?;
        }
        "LOGOUT" => {
            write_line(reader.get_mut(), "* BYE zohobr logging out").await?;
            write_line(reader.get_mut(), &format!("{tag} OK LOGOUT completed")).await?;
            return Ok(true);
        }
        "LOGIN" => {
            let tokens = parse_imap_tokens(rest);
            if tokens.len() < 2 {
                write_line(reader.get_mut(), &format!("{tag} BAD LOGIN requires user and pass"))
                    .await?;
            } else if let Some(rt) = state.authenticate(&tokens[0], &tokens[1]) {
                session.authed = Some(rt);
                write_line(reader.get_mut(), &format!("{tag} OK LOGIN completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO Authentication failed")).await?;
            }
        }
        "AUTHENTICATE" => {
            let tokens = parse_imap_tokens(rest);
            if tokens.first().map(|s| s.eq_ignore_ascii_case("PLAIN")) != Some(true) {
                write_line(
                    reader.get_mut(),
                    &format!("{tag} NO Unsupported SASL mechanism"),
                )
                .await?;
                return Ok(false);
            }
            let b64_payload = if tokens.len() >= 2 {
                tokens[1].clone()
            } else {
                write_line(reader.get_mut(), "+ ").await?;
                let mut next = String::new();
                reader.read_line(&mut next).await?;
                next.trim().to_string()
            };
            let decoded = B64.decode(b64_payload.as_bytes()).unwrap_or_default();
            let fields: Vec<&[u8]> = decoded.split(|b| *b == 0).collect();
            let (user, pass) = if fields.len() >= 3 {
                (
                    String::from_utf8_lossy(fields[1]).to_string(),
                    String::from_utf8_lossy(fields[2]).to_string(),
                )
            } else {
                (String::new(), String::new())
            };
            if let Some(rt) = state.authenticate(&user, &pass) {
                session.authed = Some(rt);
                write_line(reader.get_mut(), &format!("{tag} OK AUTHENTICATE completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO Authentication failed")).await?;
            }
        }
        "LIST" | "LSUB" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let tokens = parse_imap_tokens(rest);
            // Skip optional RFC 5258 selection options like `(SUBSCRIBED)`
            let mut idx = 0;
            if tokens.first().map(|t| t.starts_with('(')).unwrap_or(false) {
                idx = 1;
            }
            let pattern = tokens.get(idx + 1).map(String::as_str).unwrap_or("*");
            if pattern.is_empty() {
                write_line(reader.get_mut(), "* LIST (\\Noselect) \"/\" \"\"").await?;
            } else {
                let folders = state.store.list_folders(&rt.config.email)?;
                for f in folders {
                    if imap_pattern_matches(pattern, &f.imap_name) {
                        let attrs = match &f.special_use {
                            Some(su) => format!("\\HasNoChildren {su}"),
                            None => "\\HasNoChildren".to_string(),
                        };
                        write_line(
                            reader.get_mut(),
                            &format!("* {cmd} ({attrs}) \"/\" {}", quote_imap(&f.imap_name)),
                        )
                        .await?;
                    }
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK {cmd} completed")).await?;
        }
        "STATUS" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let tokens = parse_imap_tokens(rest);
            let Some(mailbox) = tokens.first() else {
                write_line(reader.get_mut(), &format!("{tag} BAD Missing mailbox")).await?;
                return Ok(false);
            };
            let Some(folder) = state
                .store
                .get_folder_by_imap_name(&rt.config.email, mailbox)?
            else {
                write_line(reader.get_mut(), &format!("{tag} NO Mailbox not found")).await?;
                return Ok(false);
            };
            let msgs = state.store.list_messages(folder.id)?;
            let unseen = msgs.iter().filter(|m| !m.seen).count();
            let upper_rest = rest.to_ascii_uppercase();
            let mut items = Vec::new();
            if upper_rest.contains("MESSAGES") {
                items.push(format!("MESSAGES {}", msgs.len()));
            }
            if upper_rest.contains("RECENT") {
                items.push("RECENT 0".to_string());
            }
            if upper_rest.contains("UIDNEXT") {
                items.push(format!("UIDNEXT {}", folder.next_uid));
            }
            if upper_rest.contains("UIDVALIDITY") {
                items.push(format!("UIDVALIDITY {}", folder.uid_validity));
            }
            if upper_rest.contains("UNSEEN") {
                items.push(format!("UNSEEN {unseen}"));
            }
            write_line(
                reader.get_mut(),
                &format!("* STATUS {} ({})", quote_imap(&folder.imap_name), items.join(" ")),
            )
            .await?;
            write_line(reader.get_mut(), &format!("{tag} OK STATUS completed")).await?;
        }
        "SELECT" | "EXAMINE" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let tokens = parse_imap_tokens(rest);
            let Some(mailbox) = tokens.first() else {
                write_line(reader.get_mut(), &format!("{tag} BAD Missing mailbox")).await?;
                return Ok(false);
            };
            let Some(folder) = state
                .store
                .get_folder_by_imap_name(&rt.config.email, mailbox)?
            else {
                write_line(reader.get_mut(), &format!("{tag} NO Mailbox not found")).await?;
                return Ok(false);
            };
            let msgs = state.store.list_messages(folder.id)?;
            let first_unseen = msgs.iter().position(|m| !m.seen).map(|i| i + 1);
            let ro = cmd == "EXAMINE";
            session.selected = Some(folder.clone());
            session.read_only = ro;

            write_line(reader.get_mut(), &format!("* {} EXISTS", msgs.len())).await?;
            write_line(reader.get_mut(), "* 0 RECENT").await?;
            write_line(
                reader.get_mut(),
                "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)",
            )
            .await?;
            write_line(
                reader.get_mut(),
                "* OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft \\*)]",
            )
            .await?;
            write_line(
                reader.get_mut(),
                &format!("* OK [UIDVALIDITY {}]", folder.uid_validity),
            )
            .await?;
            write_line(
                reader.get_mut(),
                &format!("* OK [UIDNEXT {}]", folder.next_uid),
            )
            .await?;
            if let Some(seq) = first_unseen {
                write_line(reader.get_mut(), &format!("* OK [UNSEEN {seq}]")).await?;
            }
            let mode = if ro { "READ-ONLY" } else { "READ-WRITE" };
            write_line(reader.get_mut(), &format!("{tag} OK [{mode}] {cmd} completed")).await?;
        }
        "CREATE" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let tokens = parse_imap_tokens(rest);
            let Some(mailbox) = tokens.first() else {
                write_line(reader.get_mut(), &format!("{tag} BAD Missing mailbox")).await?;
                return Ok(false);
            };
            state.store.enqueue_op(
                &rt.config.email,
                &OutboxOpKind::CreateFolder {
                    folder_name: mailbox.clone(),
                },
            )?;
            write_line(reader.get_mut(), &format!("{tag} OK CREATE queued")).await?;
        }
        "CLOSE" => {
            session.selected = None;
            session.read_only = false;
            write_line(reader.get_mut(), &format!("{tag} OK CLOSE completed")).await?;
        }
        "EXPUNGE" => {
            let (Some(rt), Some(folder)) = (&session.authed, &session.selected) else {
                write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
                return Ok(false);
            };
            if session.read_only {
                write_line(reader.get_mut(), &format!("{tag} NO Mailbox is read-only")).await?;
                return Ok(false);
            }
            let deleted = state.store.expunge_deleted(folder.id)?;
            for msg in deleted {
                state.store.enqueue_op(
                    &rt.config.email,
                    &OutboxOpKind::DeleteMessage {
                        zoho_folder_id: folder.zoho_folder_id.clone(),
                        zoho_message_id: msg.zoho_message_id,
                    },
                )?;
            }
            write_line(reader.get_mut(), &format!("{tag} OK EXPUNGE completed")).await?;
        }
        "UID" => {
            let mut sub = rest.splitn(2, ' ');
            let subcmd = sub.next().unwrap_or("").to_ascii_uppercase();
            let subrest = sub.next().unwrap_or("");
            handle_mailbox_op(reader, state, session, tag, &subcmd, subrest, true).await?;
        }
        "FETCH" | "STORE" | "SEARCH" | "MOVE" | "COPY" => {
            handle_mailbox_op(reader, state, session, tag, &cmd, rest, false).await?;
        }
        "APPEND" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            // Parse literal size `{N}` at the end of the APPEND command line.
            let literal_len = extract_literal_len(rest);
            let tokens = parse_imap_tokens(rest);
            let mailbox = tokens.first().map(String::as_str).unwrap_or("Drafts");
            if let Some(len) = literal_len {
                write_line(reader.get_mut(), "+ Ready for literal data").await?;
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await?;
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await?;

                if mailbox.eq_ignore_ascii_case("Drafts") {
                    if let Ok(mail) = parse_outbound_rfc822(
                        &buf,
                        &rt.config.email,
                        &[],
                        Some("saveDraft".to_string()),
                    ) {
                        if let Err(e) = rt.zoho.send_mail(&mail).await {
                            warn!(account = %rt.config.email, error = %e, "saveDraft failed");
                        }
                    }
                }
                write_line(reader.get_mut(), &format!("{tag} OK APPEND completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} BAD Expected literal size")).await?;
            }
        }
        "IDLE" => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            write_line(reader.get_mut(), "+ idling").await?;
            let mut rx = rt.notify_tx.subscribe();
            let mut done_line = String::new();
            loop {
                tokio::select! {
                    res = reader.read_line(&mut done_line) => {
                        let n = res?;
                        if n == 0 {
                            return Ok(true);
                        }
                        if done_line.trim().eq_ignore_ascii_case("DONE") {
                            break;
                        }
                        done_line.clear();
                    }
                    Ok(_) = rx.recv() => {
                        if let Some(folder) = &session.selected {
                            let msgs = state.store.list_messages(folder.id)?;
                            write_line(reader.get_mut(), &format!("* {} EXISTS", msgs.len())).await?;
                        }
                    }
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK IDLE terminated")).await?;
        }
        _ => {
            write_line(reader.get_mut(), &format!("{tag} BAD Unknown command {cmd}")).await?;
        }
    }

    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn handle_mailbox_op<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &mut ImapSession,
    tag: &str,
    cmd: &str,
    rest: &str,
    by_uid: bool,
) -> Result<()> {
    let (Some(rt), Some(folder)) = (&session.authed, &session.selected) else {
        write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
        return Ok(());
    };
    let msgs = state.store.list_messages(folder.id)?;

    match cmd {
        "SEARCH" => {
            let upper = rest.to_ascii_uppercase();
            let want_unseen = upper.contains("UNSEEN") || upper.contains("NOT SEEN");
            let want_seen = !want_unseen && upper.contains("SEEN");
            let want_not_flagged = upper.contains("UNFLAGGED") || upper.contains("NOT FLAGGED");
            let want_flagged = !want_not_flagged && upper.contains("FLAGGED");
            let want_not_deleted = upper.contains("UNDELETED") || upper.contains("NOT DELETED");
            let want_deleted = !want_not_deleted && upper.contains("DELETED");

            let mut hits = Vec::new();
            for (idx, m) in msgs.iter().enumerate() {
                let seq = (idx + 1) as u32;
                let mut ok = true;
                if want_unseen && m.seen {
                    ok = false;
                } else if want_seen && !m.seen {
                    ok = false;
                }
                if want_not_flagged && m.flagged {
                    ok = false;
                } else if want_flagged && !m.flagged {
                    ok = false;
                }
                if want_not_deleted && m.deleted {
                    ok = false;
                } else if want_deleted && !m.deleted {
                    ok = false;
                }
                if ok {
                    hits.push(if by_uid { m.uid } else { seq });
                }
            }
            let list = hits
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            if list.is_empty() {
                write_line(reader.get_mut(), "* SEARCH").await?;
            } else {
                write_line(reader.get_mut(), &format!("* SEARCH {list}")).await?;
            }
            write_line(reader.get_mut(), &format!("{tag} OK SEARCH completed")).await?;
        }
        "FETCH" => {
            let mut parts = rest.splitn(2, ' ');
            let seq_set = parts.next().unwrap_or("");
            let items_orig = parts.next().unwrap_or("");
            let items_raw = items_orig.to_ascii_uppercase();
            let max_id = if by_uid {
                msgs.last().map(|m| m.uid).unwrap_or(0)
            } else {
                msgs.len() as u32
            };
            let want_flags = items_raw.contains("FLAGS") || items_raw.contains("FAST") || items_raw.contains("ALL") || items_raw.contains("FULL");
            let want_uid = by_uid || items_raw.contains("UID");
            let want_size = items_raw.contains("RFC822.SIZE") || items_raw.contains("FAST") || items_raw.contains("ALL") || items_raw.contains("FULL");
            let want_date = items_raw.contains("INTERNALDATE") || items_raw.contains("FAST") || items_raw.contains("ALL") || items_raw.contains("FULL");
            let want_envelope = items_raw.contains("ENVELOPE") || items_raw.contains("ALL") || items_raw.contains("FULL");
            let want_bodystructure = items_raw.contains("BODYSTRUCTURE") || items_raw.contains("FULL");
            let want_body_full = items_raw.contains("BODY[]") || items_raw.contains("BODY.PEEK[]") || (items_raw.contains("RFC822") && !items_raw.contains("RFC822.SIZE") && !items_raw.contains("RFC822.HEADER"));
            let want_header = items_raw.contains("HEADER");
            let header_label = extract_header_fetch_label(items_orig);
            let mark_seen = (items_raw.contains("BODY[]") || (items_raw.contains("RFC822") && !items_raw.contains("RFC822.SIZE") && !items_raw.contains("RFC822.HEADER")))
                && !items_raw.contains("PEEK");

            for (idx, m) in msgs.iter().enumerate() {
                let seq = (idx + 1) as u32;
                let id = if by_uid { m.uid } else { seq };
                if !seq_set_contains(seq_set, id, max_id) {
                    continue;
                }

                let mut resp_items: Vec<String> = Vec::new();
                if want_uid {
                    resp_items.push(format!("UID {}", m.uid));
                }
                if want_flags {
                    resp_items.push(format!("FLAGS ({})", format_flags(m)));
                }
                if want_date {
                    let dt = DateTime::<Utc>::from_timestamp(m.received_ts, 0)
                        .unwrap_or_else(Utc::now);
                    resp_items.push(format!(
                        "INTERNALDATE \"{}\"",
                        dt.format("%d-%b-%Y %H:%M:%S +0000")
                    ));
                }
                if want_envelope {
                    resp_items.push(format!("ENVELOPE {}", format_envelope(m)));
                }
                if want_bodystructure {
                    let sz = m.raw_rfc822.as_ref().map(|r| r.len()).unwrap_or(m.size);
                    resp_items.push(format!(
                        "BODYSTRUCTURE (\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {sz} 1)"
                    ));
                }

                let mut raw_opt: Option<Vec<u8>> = None;
                if want_body_full {
                    raw_opt = state.ensure_message_raw(rt, folder, m).await.ok();
                }

                if want_size {
                    let sz = raw_opt.as_ref().map(|r| r.len()).unwrap_or(m.size);
                    resp_items.push(format!("RFC822.SIZE {sz}"));
                }

                if want_body_full {
                    let bytes = raw_opt.unwrap_or_default();
                    let label = if items_raw.contains("RFC822") && !items_raw.contains("BODY") {
                        "RFC822"
                    } else {
                        "BODY[]"
                    };
                    let prefix = format!("* {seq} FETCH ({} {label} {{{}}}\r\n", resp_items.join(" "), bytes.len());
                    reader.get_mut().write_all(prefix.as_bytes()).await?;
                    reader.get_mut().write_all(&bytes).await?;
                    reader.get_mut().write_all(b")\r\n").await?;
                    reader.get_mut().flush().await?;

                    if mark_seen && !m.seen && !session.read_only {
                        let _ = state
                            .store
                            .update_flags(folder.id, m.uid, Some(true), None, None, None, None);
                        let _ = state.store.enqueue_op(
                            &rt.config.email,
                            &OutboxOpKind::SetSeen {
                                zoho_message_id: m.zoho_message_id.clone(),
                                seen: true,
                            },
                        );
                    }
                } else if want_header {
                    let hdr_bytes = match &m.raw_rfc822 {
                        Some(raw) => extract_headers(raw).to_vec(),
                        None => synthesize_headers(m),
                    };
                    let prefix = format!(
                        "* {seq} FETCH ({} {header_label} {{{}}}\r\n",
                        resp_items.join(" "),
                        hdr_bytes.len()
                    );
                    reader.get_mut().write_all(prefix.as_bytes()).await?;
                    reader.get_mut().write_all(&hdr_bytes).await?;
                    reader.get_mut().write_all(b")\r\n").await?;
                    reader.get_mut().flush().await?;
                } else {
                    write_line(
                        reader.get_mut(),
                        &format!("* {seq} FETCH ({})", resp_items.join(" ")),
                    )
                    .await?;
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK FETCH completed")).await?;
        }
        "STORE" => {
            if session.read_only {
                write_line(reader.get_mut(), &format!("{tag} NO Mailbox is read-only")).await?;
                return Ok(());
            }
            let mut parts = rest.splitn(3, ' ');
            let seq_set = parts.next().unwrap_or("");
            let action = parts.next().unwrap_or("").to_ascii_uppercase();
            let flags_raw = parts.next().unwrap_or("").to_ascii_uppercase();
            let silent = action.contains(".SILENT");
            let max_id = if by_uid {
                msgs.last().map(|m| m.uid).unwrap_or(0)
            } else {
                msgs.len() as u32
            };

            let has_seen = flags_raw.contains("\\SEEN");
            let has_flagged = flags_raw.contains("\\FLAGGED");
            let has_answered = flags_raw.contains("\\ANSWERED");
            let has_deleted = flags_raw.contains("\\DELETED");
            let has_draft = flags_raw.contains("\\DRAFT");

            for (idx, m) in msgs.iter().enumerate() {
                let seq = (idx + 1) as u32;
                let id = if by_uid { m.uid } else { seq };
                if !seq_set_contains(seq_set, id, max_id) {
                    continue;
                }

                let (seen, flagged, answered, deleted, draft) = if action.starts_with('+') {
                    (
                        has_seen.then_some(true),
                        has_flagged.then_some(true),
                        has_answered.then_some(true),
                        has_deleted.then_some(true),
                        has_draft.then_some(true),
                    )
                } else if action.starts_with('-') {
                    (
                        has_seen.then_some(false),
                        has_flagged.then_some(false),
                        has_answered.then_some(false),
                        has_deleted.then_some(false),
                        has_draft.then_some(false),
                    )
                } else {
                    (
                        Some(has_seen),
                        Some(has_flagged),
                        Some(has_answered),
                        Some(has_deleted),
                        Some(has_draft),
                    )
                };

                if let Some(updated) = state
                    .store
                    .update_flags(folder.id, m.uid, seen, flagged, answered, deleted, draft)?
                {
                    if let Some(s) = seen {
                        state.store.enqueue_op(
                            &rt.config.email,
                            &OutboxOpKind::SetSeen {
                                zoho_message_id: updated.zoho_message_id.clone(),
                                seen: s,
                            },
                        )?;
                    }
                    if let Some(f) = flagged {
                        state.store.enqueue_op(
                            &rt.config.email,
                            &OutboxOpKind::SetFlagged {
                                zoho_message_id: updated.zoho_message_id.clone(),
                                flagged: f,
                            },
                        )?;
                    }
                    if !silent {
                        write_line(
                            reader.get_mut(),
                            &format!(
                                "* {seq} FETCH (UID {} FLAGS ({}))",
                                updated.uid,
                                format_flags(&updated)
                            ),
                        )
                        .await?;
                    }
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK STORE completed")).await?;
        }
        "MOVE" | "COPY" => {
            let tokens = parse_imap_tokens(rest);
            if tokens.len() < 2 {
                write_line(reader.get_mut(), &format!("{tag} BAD Missing arguments")).await?;
                return Ok(());
            }
            let seq_set = &tokens[0];
            let dest_name = &tokens[1];
            let Some(dest_folder) = state
                .store
                .get_folder_by_imap_name(&rt.config.email, dest_name)?
            else {
                write_line(reader.get_mut(), &format!("{tag} NO [TRYCREATE] Mailbox not found"))
                    .await?;
                return Ok(());
            };
            let max_id = if by_uid {
                msgs.last().map(|m| m.uid).unwrap_or(0)
            } else {
                msgs.len() as u32
            };
            for (idx, m) in msgs.iter().enumerate() {
                let seq = (idx + 1) as u32;
                let id = if by_uid { m.uid } else { seq };
                if !seq_set_contains(seq_set, id, max_id) {
                    continue;
                }
                if cmd == "MOVE" {
                    if let Some((moved, _new_uid)) =
                        state.store.move_message_local(folder.id, m.uid, dest_folder.id)?
                    {
                        state.store.enqueue_op(
                            &rt.config.email,
                            &OutboxOpKind::MoveMessage {
                                zoho_message_id: moved.zoho_message_id,
                                dest_zoho_folder_id: dest_folder.zoho_folder_id.clone(),
                            },
                        )?;
                    }
                }
            }
            write_line(reader.get_mut(), &format!("{tag} OK {cmd} completed")).await?;
        }
        _ => {
            write_line(reader.get_mut(), &format!("{tag} BAD Unsupported command {cmd}")).await?;
        }
    }

    Ok(())
}

fn format_flags(m: &MessageRow) -> String {
    let mut f = Vec::new();
    if m.seen {
        f.push("\\Seen");
    }
    if m.answered {
        f.push("\\Answered");
    }
    if m.flagged {
        f.push("\\Flagged");
    }
    if m.deleted {
        f.push("\\Deleted");
    }
    if m.draft {
        f.push("\\Draft");
    }
    f.join(" ")
}

fn format_envelope(m: &MessageRow) -> String {
    let dt = DateTime::<Utc>::from_timestamp(m.received_ts, 0).unwrap_or_else(Utc::now);
    let date = quote_imap(&dt.to_rfc2822());
    let subj = quote_imap(&m.subject);
    let from = format_imap_addr(&m.from_addr);
    let to = format_imap_addr(&m.to_addr);
    let cc = if m.cc_addr.trim().is_empty() {
        "NIL".to_string()
    } else {
        format_imap_addr(&m.cc_addr)
    };
    let msg_id = m
        .message_id_header
        .as_deref()
        .map(quote_imap)
        .unwrap_or_else(|| "NIL".to_string());
    format!("({date} {subj} {from} {from} {from} {to} {cc} NIL NIL {msg_id})")
}

fn format_imap_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return "NIL".to_string();
    }
    let clean = trimmed
        .trim_matches(|c| c == '<' || c == '>' || c == '"')
        .to_string();
    let (local, host) = clean.split_once('@').unwrap_or((&clean, "zoho.com"));
    format!("((NIL NIL {} {}))", quote_imap(local), quote_imap(host))
}

fn extract_headers(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[..pos + 4]
    } else {
        raw
    }
}

fn synthesize_headers(m: &MessageRow) -> Vec<u8> {
    let dt = DateTime::<Utc>::from_timestamp(m.received_ts, 0).unwrap_or_else(Utc::now);
    let msg_id = m
        .message_id_header
        .clone()
        .unwrap_or_else(|| format!("<{}@zohobr.local>", m.zoho_message_id));
    let mut s = String::new();
    s.push_str(&format!("Date: {}\r\n", dt.to_rfc2822()));
    s.push_str(&format!("From: {}\r\n", m.from_addr.replace(['\r', '\n'], " ")));
    s.push_str(&format!("To: {}\r\n", m.to_addr.replace(['\r', '\n'], " ")));
    if !m.cc_addr.trim().is_empty() {
        s.push_str(&format!("Cc: {}\r\n", m.cc_addr.replace(['\r', '\n'], " ")));
    }
    s.push_str(&format!("Subject: {}\r\n", m.subject.replace(['\r', '\n'], " ")));
    s.push_str(&format!("Message-ID: {}\r\n", msg_id.replace(['\r', '\n'], " ")));
    s.push_str("\r\n");
    s.into_bytes()
}

fn extract_header_fetch_label(items_orig: &str) -> String {
    let upper = items_orig.to_ascii_uppercase();
    if upper.contains("RFC822.HEADER") {
        return "RFC822.HEADER".to_string();
    }
    if let Some(start) = upper.find("BODY.PEEK[") {
        if let Some(end_rel) = items_orig[start..].find(']') {
            let section = &items_orig[start + "BODY.PEEK[".len()..start + end_rel];
            return format!("BODY[{section}]");
        }
    }
    if let Some(start) = upper.find("BODY[") {
        if let Some(end_rel) = items_orig[start..].find(']') {
            let section = &items_orig[start + "BODY[".len()..start + end_rel];
            return format!("BODY[{section}]");
        }
    }
    "BODY[HEADER]".to_string()
}

fn quote_imap(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn parse_imap_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escape = false;

    for ch in s.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escape = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn extract_literal_len(s: &str) -> Option<usize> {
    let start = s.rfind('{')?;
    let end = s.rfind('}')?;
    if end <= start {
        return None;
    }
    let inner = s[start + 1..end].trim_end_matches('+');
    inner.parse().ok()
}

fn imap_pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" || pattern == "%" {
        return true;
    }
    pattern.eq_ignore_ascii_case(name)
}

fn seq_set_contains(seq_set: &str, id: u32, max_id: u32) -> bool {
    for part in seq_set.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once(':') {
            let start = if a == "*" {
                max_id
            } else {
                a.parse::<u32>().unwrap_or(0)
            };
            let end = if b == "*" {
                max_id
            } else {
                b.parse::<u32>().unwrap_or(0)
            };
            let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
            if id >= lo && id <= hi {
                return true;
            }
        } else if part == "*" {
            if id == max_id {
                return true;
            }
        } else if let Ok(v) = part.parse::<u32>() {
            if id == v {
                return true;
            }
        }
    }
    false
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_set_matching() {
        assert!(seq_set_contains("1:5", 3, 10));
        assert!(!seq_set_contains("1:5", 6, 10));
        assert!(seq_set_contains("1,3,5:*", 9, 10));
        assert!(seq_set_contains("*", 10, 10));
    }
}
