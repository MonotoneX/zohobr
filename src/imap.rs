use std::net::SocketAddr;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, NaiveDate, Utc};
use imap_codec::CommandCodec;
use imap_codec::decode::{CommandDecodeError, Decoder};
use imap_codec::imap_types::IntoStatic;
use imap_codec::imap_types::auth::AuthMechanism;
use imap_codec::imap_types::command::{Command, CommandBody};
use imap_codec::imap_types::core::{AString, LiteralMode};
use imap_codec::imap_types::extensions::binary::LiteralOrLiteral8;
use imap_codec::imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItemName, Section,
};
use imap_codec::imap_types::flag::{Flag, StoreResponse, StoreType};
use imap_codec::imap_types::mailbox::{ListMailbox, Mailbox};
use imap_codec::imap_types::search::SearchKey;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_codec::imap_types::status::StatusDataItemName;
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
    let greeting = if tls.is_some() {
        "* OK [CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN SASL-IR IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID UNSELECT LITERAL+] zohobr IMAP ready"
    } else {
        "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID UNSELECT LITERAL+] zohobr IMAP ready"
    };
    write_line(reader.get_mut(), greeting).await?;

    let mut session = ImapSession::default();
    let mut buf = Vec::new();

    loop {
        let Some(cmd) = read_command(&mut reader, &mut buf).await? else {
            return Ok(());
        };

        if matches!(cmd.body, CommandBody::StartTLS) {
            let tag = cmd.tag.inner();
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

        if handle_imap_command(&mut reader, &state, &mut session, cmd, tls.is_some()).await? {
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
    let mut buf = Vec::new();

    loop {
        let Some(cmd) = read_command(&mut reader, &mut buf).await? else {
            return Ok(());
        };
        if handle_imap_command(&mut reader, &state, &mut session, cmd, !is_tls).await? {
            return Ok(());
        }
    }
}

/// Read and decode one complete IMAP command (including any synchronizing literals) using `imap-codec`.
async fn read_command<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    buf: &mut Vec<u8>,
) -> Result<Option<Command<'static>>> {
    let codec = CommandCodec::default();
    loop {
        if !buf.is_empty() {
            match codec.decode(buf) {
                Ok((rem, cmd)) => {
                    let owned = cmd.into_static();
                    let consumed = buf.len() - rem.len();
                    buf.drain(..consumed);
                    return Ok(Some(owned));
                }
                Err(CommandDecodeError::LiteralFound { length, mode, .. }) => {
                    if mode == LiteralMode::Sync {
                        write_line(reader.get_mut(), "+ Ready for literal data").await?;
                    }
                    let len = length as usize;
                    let start = buf.len();
                    buf.resize(start + len, 0);
                    reader.read_exact(&mut buf[start..]).await?;
                    // Read the trailing line after the literal
                    let n = reader.read_until(b'\n', buf).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    continue;
                }
                Err(CommandDecodeError::Incomplete) => {
                    // Fall through to read another line
                }
                Err(CommandDecodeError::Failed) => {
                    // Extract tag from the bad line if present, then discard line
                    let line_end = buf
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|p| p + 1)
                        .unwrap_or(buf.len());
                    let bad_line = String::from_utf8_lossy(&buf[..line_end]).trim().to_string();
                    buf.drain(..line_end);
                    if !bad_line.is_empty() {
                        warn!(line = %bad_line, "IMAP decode failed");
                        let tag = bad_line.split_whitespace().next().unwrap_or("*");
                        write_line(
                            reader.get_mut(),
                            &format!("{tag} BAD Could not parse IMAP command"),
                        )
                        .await?;
                    }
                    continue;
                }
            }
        }

        let n = reader.read_until(b'\n', buf).await?;
        if n == 0 {
            return Ok(None);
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
    cmd: Command<'static>,
    offer_starttls: bool,
) -> Result<bool> {
    let tag = cmd.tag.inner().to_string();
    debug!(tag = %tag, cmd = cmd.name(), "IMAP <<<");

    match cmd.body {
        CommandBody::Capability => {
            let caps = if offer_starttls {
                "IMAP4rev1 STARTTLS AUTH=PLAIN SASL-IR IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID UNSELECT LITERAL+"
            } else {
                "IMAP4rev1 AUTH=PLAIN SASL-IR IDLE MOVE UIDPLUS SPECIAL-USE NAMESPACE ID UNSELECT LITERAL+"
            };
            write_line(reader.get_mut(), &format!("* CAPABILITY {caps}")).await?;
            write_line(reader.get_mut(), &format!("{tag} OK CAPABILITY completed")).await?;
        }
        CommandBody::Namespace => {
            write_line(reader.get_mut(), "* NAMESPACE ((\"\" \"/\")) NIL NIL").await?;
            write_line(reader.get_mut(), &format!("{tag} OK NAMESPACE completed")).await?;
        }
        CommandBody::Id { .. } => {
            write_line(
                reader.get_mut(),
                "* ID (\"name\" \"zohobr\" \"version\" \"0.1.0\")",
            )
            .await?;
            write_line(reader.get_mut(), &format!("{tag} OK ID completed")).await?;
        }
        CommandBody::Enable { .. } => {
            write_line(reader.get_mut(), "* ENABLED").await?;
            write_line(reader.get_mut(), &format!("{tag} OK ENABLE completed")).await?;
        }
        CommandBody::Noop | CommandBody::Check => {
            if let Some(folder) = &session.selected {
                let msgs = state.store.list_messages(folder.id)?;
                write_line(reader.get_mut(), &format!("* {} EXISTS", msgs.len())).await?;
            }
            write_line(reader.get_mut(), &format!("{tag} OK completed")).await?;
        }
        CommandBody::Logout => {
            write_line(reader.get_mut(), "* BYE zohobr logging out").await?;
            write_line(reader.get_mut(), &format!("{tag} OK LOGOUT completed")).await?;
            return Ok(true);
        }
        CommandBody::Login { username, password } => {
            let user = astring_to_string(&username);
            let pass = astring_to_string(password.declassify());
            if let Some(rt) = state.authenticate(&user, &pass) {
                session.authed = Some(rt);
                write_line(reader.get_mut(), &format!("{tag} OK LOGIN completed")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} NO Authentication failed")).await?;
            }
        }
        CommandBody::Authenticate {
            mechanism,
            initial_response,
        } => {
            if !matches!(mechanism, AuthMechanism::Plain) {
                write_line(
                    reader.get_mut(),
                    &format!("{tag} NO Unsupported SASL mechanism"),
                )
                .await?;
                return Ok(false);
            }
            let decoded = if let Some(ir) = initial_response {
                ir.declassify().to_vec()
            } else {
                write_line(reader.get_mut(), "+ ").await?;
                let mut next = String::new();
                reader.read_line(&mut next).await?;
                B64.decode(next.trim().as_bytes()).unwrap_or_default()
            };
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
        CommandBody::List {
            mailbox_wildcard, ..
        } => {
            handle_list(reader, state, session, &tag, "LIST", &mailbox_wildcard).await?;
        }
        CommandBody::Lsub {
            mailbox_wildcard, ..
        } => {
            handle_list(reader, state, session, &tag, "LSUB", &mailbox_wildcard).await?;
        }
        CommandBody::Subscribe { .. } | CommandBody::Unsubscribe { .. } => {
            if session.authed.is_none() {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
            } else {
                write_line(reader.get_mut(), &format!("{tag} OK completed")).await?;
            }
        }
        CommandBody::Status {
            mailbox,
            item_names,
        } => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let mb_name = mailbox_to_string(&mailbox);
            let Some(folder) = state
                .store
                .get_folder_by_imap_name(&rt.config.email, &mb_name)?
            else {
                write_line(reader.get_mut(), &format!("{tag} NO Mailbox not found")).await?;
                return Ok(false);
            };
            let msgs = state.store.list_messages(folder.id)?;
            let unseen = msgs.iter().filter(|m| !m.seen).count();
            let mut items = Vec::new();
            for item in item_names.iter() {
                match item {
                    StatusDataItemName::Messages => items.push(format!("MESSAGES {}", msgs.len())),
                    StatusDataItemName::Recent => items.push("RECENT 0".to_string()),
                    StatusDataItemName::UidNext => items.push(format!("UIDNEXT {}", folder.next_uid)),
                    StatusDataItemName::UidValidity => {
                        items.push(format!("UIDVALIDITY {}", folder.uid_validity))
                    }
                    StatusDataItemName::Unseen => items.push(format!("UNSEEN {unseen}")),
                    StatusDataItemName::Deleted => {
                        let del = msgs.iter().filter(|m| m.deleted).count();
                        items.push(format!("DELETED {del}"));
                    }
                    _ => {}
                }
            }
            write_line(
                reader.get_mut(),
                &format!(
                    "* STATUS {} ({})",
                    quote_imap(&folder.imap_name),
                    items.join(" ")
                ),
            )
            .await?;
            write_line(reader.get_mut(), &format!("{tag} OK STATUS completed")).await?;
        }
        CommandBody::Select { mailbox, .. } => {
            handle_select(reader, state, session, &tag, &mailbox, false).await?;
        }
        CommandBody::Examine { mailbox, .. } => {
            handle_select(reader, state, session, &tag, &mailbox, true).await?;
        }
        CommandBody::Create { mailbox } => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let mb_name = mailbox_to_string(&mailbox);
            state.store.enqueue_op(
                &rt.config.email,
                &OutboxOpKind::CreateFolder {
                    folder_name: mb_name,
                },
            )?;
            write_line(reader.get_mut(), &format!("{tag} OK CREATE queued")).await?;
        }
        CommandBody::Close | CommandBody::Unselect => {
            session.selected = None;
            session.read_only = false;
            write_line(reader.get_mut(), &format!("{tag} OK completed")).await?;
        }
        CommandBody::Expunge | CommandBody::ExpungeUid { .. } => {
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
        CommandBody::Search { criteria, uid, .. } => {
            let Some(folder) = &session.selected else {
                write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
                return Ok(false);
            };
            let msgs = state.store.list_messages(folder.id)?;
            let max_seq = msgs.len() as u32;
            let max_uid = msgs.last().map(|m| m.uid).unwrap_or(0);
            let mut hits = Vec::new();
            for (idx, m) in msgs.iter().enumerate() {
                let seq = (idx + 1) as u32;
                let matched = criteria
                    .as_ref()
                    .iter()
                    .all(|key| eval_search_key(key, m, seq, max_seq, max_uid));
                if matched {
                    hits.push(if uid { m.uid } else { seq });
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
        CommandBody::Fetch {
            sequence_set,
            macro_or_item_names,
            uid,
            ..
        } => {
            handle_fetch(
                reader,
                state,
                session,
                &tag,
                &sequence_set,
                &macro_or_item_names,
                uid,
            )
            .await?;
        }
        CommandBody::Store {
            sequence_set,
            kind,
            response,
            flags,
            uid,
            ..
        } => {
            handle_store(
                reader,
                state,
                session,
                &tag,
                &sequence_set,
                kind,
                response,
                &flags,
                uid,
            )
            .await?;
        }
        CommandBody::Move {
            sequence_set,
            mailbox,
            uid,
        } => {
            handle_move_or_copy(reader, state, session, &tag, &sequence_set, &mailbox, uid, true)
                .await?;
        }
        CommandBody::Copy {
            sequence_set,
            mailbox,
            uid,
        } => {
            handle_move_or_copy(
                reader,
                state,
                session,
                &tag,
                &sequence_set,
                &mailbox,
                uid,
                false,
            )
            .await?;
        }
        CommandBody::Append {
            mailbox, message, ..
        } => {
            let Some(rt) = &session.authed else {
                write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
                return Ok(false);
            };
            let mb_name = mailbox_to_string(&mailbox);
            let bytes: &[u8] = match &message {
                LiteralOrLiteral8::Literal(l) => l.as_ref(),
                LiteralOrLiteral8::Literal8(l) => l.data.as_ref(),
            };
            if mb_name.eq_ignore_ascii_case("Drafts") {
                if let Ok(mail) = parse_outbound_rfc822(
                    bytes,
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
        }
        CommandBody::Idle => {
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
        other => {
            write_line(
                reader.get_mut(),
                &format!("{tag} NO Command {} not supported", other.name()),
            )
            .await?;
        }
    }

    Ok(false)
}

async fn handle_list<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &ImapSession,
    tag: &str,
    verb: &str,
    wildcard: &ListMailbox<'_>,
) -> Result<()> {
    let Some(rt) = &session.authed else {
        write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
        return Ok(());
    };
    let pattern = list_mailbox_to_string(wildcard);
    if pattern.is_empty() {
        write_line(
            reader.get_mut(),
            &format!("* {verb} (\\Noselect) \"/\" \"\""),
        )
        .await?;
    } else {
        let folders = state.store.list_folders(&rt.config.email)?;
        for f in folders {
            if imap_pattern_matches(&pattern, &f.imap_name) {
                let attrs = match &f.special_use {
                    Some(su) => format!("\\HasNoChildren {su}"),
                    None => "\\HasNoChildren".to_string(),
                };
                write_line(
                    reader.get_mut(),
                    &format!("* {verb} ({attrs}) \"/\" {}", quote_imap(&f.imap_name)),
                )
                .await?;
            }
        }
    }
    write_line(reader.get_mut(), &format!("{tag} OK {verb} completed")).await?;
    Ok(())
}

async fn handle_select<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &mut ImapSession,
    tag: &str,
    mailbox: &Mailbox<'_>,
    read_only: bool,
) -> Result<()> {
    let Some(rt) = &session.authed else {
        write_line(reader.get_mut(), &format!("{tag} NO Not authenticated")).await?;
        return Ok(());
    };
    let mb_name = mailbox_to_string(mailbox);
    let Some(folder) = state
        .store
        .get_folder_by_imap_name(&rt.config.email, &mb_name)?
    else {
        write_line(reader.get_mut(), &format!("{tag} NO Mailbox not found")).await?;
        return Ok(());
    };
    let msgs = state.store.list_messages(folder.id)?;
    let first_unseen = msgs.iter().position(|m| !m.seen).map(|i| i + 1);
    session.selected = Some(folder.clone());
    session.read_only = read_only;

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
    let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
    let verb = if read_only { "EXAMINE" } else { "SELECT" };
    write_line(
        reader.get_mut(),
        &format!("{tag} OK [{mode}] {verb} completed"),
    )
    .await?;
    Ok(())
}

async fn handle_fetch<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &ImapSession,
    tag: &str,
    seq_set: &SequenceSet,
    macro_or_items: &MacroOrMessageDataItemNames<'_>,
    by_uid: bool,
) -> Result<()> {
    let (Some(rt), Some(folder)) = (&session.authed, &session.selected) else {
        write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
        return Ok(());
    };
    let msgs = state.store.list_messages(folder.id)?;
    let max_id = if by_uid {
        msgs.last().map(|m| m.uid).unwrap_or(0)
    } else {
        msgs.len() as u32
    };

    let items: Vec<MessageDataItemName<'_>> = match macro_or_items {
        MacroOrMessageDataItemNames::Macro(m) => m.expand(),
        MacroOrMessageDataItemNames::MessageDataItemNames(v) => v.clone(),
    };

    for (idx, m) in msgs.iter().enumerate() {
        let seq = (idx + 1) as u32;
        let id = if by_uid { m.uid } else { seq };
        if !seq_set_contains(seq_set, id, max_id) {
            continue;
        }

        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut include_uid = by_uid;
        let mut mark_seen = false;
        let mut raw_cache: Option<Vec<u8>> = None;

        for item in &items {
            match item {
                MessageDataItemName::Uid => {
                    include_uid = true;
                }
                MessageDataItemName::Flags => {
                    parts.push(format!("FLAGS ({})", format_flags(m)).into_bytes());
                }
                MessageDataItemName::InternalDate => {
                    let dt = DateTime::<Utc>::from_timestamp(m.received_ts, 0)
                        .unwrap_or_else(Utc::now);
                    parts.push(
                        format!(
                            "INTERNALDATE \"{}\"",
                            dt.format("%d-%b-%Y %H:%M:%S +0000")
                        )
                        .into_bytes(),
                    );
                }
                MessageDataItemName::Rfc822Size => {
                    let sz = m.raw_rfc822.as_ref().map(|r| r.len()).unwrap_or(m.size);
                    parts.push(format!("RFC822.SIZE {sz}").into_bytes());
                }
                MessageDataItemName::Envelope => {
                    parts.push(format!("ENVELOPE {}", format_envelope(m)).into_bytes());
                }
                MessageDataItemName::Body | MessageDataItemName::BodyStructure => {
                    let sz = m.raw_rfc822.as_ref().map(|r| r.len()).unwrap_or(m.size);
                    let name = if matches!(item, MessageDataItemName::BodyStructure) {
                        "BODYSTRUCTURE"
                    } else {
                        "BODY"
                    };
                    parts.push(
                        format!(
                            "{name} (\"TEXT\" \"HTML\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {sz} 1)"
                        )
                        .into_bytes(),
                    );
                }
                MessageDataItemName::Rfc822Header => {
                    let hdr = match &m.raw_rfc822 {
                        Some(raw) => extract_headers(raw).to_vec(),
                        None => synthesize_headers(m),
                    };
                    parts.push(format_literal_item("RFC822.HEADER", &hdr));
                }
                MessageDataItemName::Rfc822 | MessageDataItemName::Rfc822Text => {
                    if raw_cache.is_none() {
                        raw_cache = state.ensure_message_raw(rt, folder, m).await.ok();
                    }
                    let full = raw_cache.as_deref().unwrap_or(&[]);
                    let (label, data) = if matches!(item, MessageDataItemName::Rfc822Text) {
                        ("RFC822.TEXT", extract_body_only(full))
                    } else {
                        ("RFC822", full)
                    };
                    parts.push(format_literal_item(label, data));
                    mark_seen = true;
                }
                MessageDataItemName::BodyExt {
                    section,
                    partial,
                    peek,
                } => {
                    if !peek {
                        mark_seen = true;
                    }
                    let (section_label, data_vec) = match section {
                        Some(Section::Header(_)) => {
                            let hdr = match &m.raw_rfc822 {
                                Some(raw) => extract_headers(raw).to_vec(),
                                None => synthesize_headers(m),
                            };
                            ("HEADER".to_string(), hdr)
                        }
                        Some(Section::HeaderFields(_, fields)) => {
                            let names: Vec<String> =
                                fields.as_ref().iter().map(astring_to_string).collect();
                            let hdr = match &m.raw_rfc822 {
                                Some(raw) => extract_headers(raw).to_vec(),
                                None => synthesize_headers(m),
                            };
                            let filtered = filter_headers(&hdr, &names, false);
                            let label = format!("HEADER.FIELDS ({})", names.join(" "));
                            (label, filtered)
                        }
                        Some(Section::HeaderFieldsNot(_, fields)) => {
                            let names: Vec<String> =
                                fields.as_ref().iter().map(astring_to_string).collect();
                            let hdr = match &m.raw_rfc822 {
                                Some(raw) => extract_headers(raw).to_vec(),
                                None => synthesize_headers(m),
                            };
                            let filtered = filter_headers(&hdr, &names, true);
                            let label = format!("HEADER.FIELDS.NOT ({})", names.join(" "));
                            (label, filtered)
                        }
                        Some(Section::Text(_)) => {
                            if raw_cache.is_none() {
                                raw_cache = state.ensure_message_raw(rt, folder, m).await.ok();
                            }
                            let body = extract_body_only(raw_cache.as_deref().unwrap_or(&[]));
                            ("TEXT".to_string(), body.to_vec())
                        }
                        Some(Section::Part(p)) => {
                            if raw_cache.is_none() {
                                raw_cache = state.ensure_message_raw(rt, folder, m).await.ok();
                            }
                            let label = p
                                .0
                                .as_ref()
                                .iter()
                                .map(|n| n.to_string())
                                .collect::<Vec<_>>()
                                .join(".");
                            let body = extract_body_only(raw_cache.as_deref().unwrap_or(&[]));
                            (label, body.to_vec())
                        }
                        Some(Section::Mime(p)) => {
                            let label = format!(
                                "{}.MIME",
                                p.0.as_ref()
                                    .iter()
                                    .map(|n| n.to_string())
                                    .collect::<Vec<_>>()
                                    .join(".")
                            );
                            (
                                label,
                                b"Content-Type: text/html; charset=utf-8\r\n\r\n".to_vec(),
                            )
                        }
                        None => {
                            if raw_cache.is_none() {
                                raw_cache = state.ensure_message_raw(rt, folder, m).await.ok();
                            }
                            (String::new(), raw_cache.clone().unwrap_or_default())
                        }
                    };

                    let (full_label, slice): (String, &[u8]) = if let Some((offset, count)) =
                        partial
                    {
                        let start = (*offset as usize).min(data_vec.len());
                        let end = start.saturating_add(count.get() as usize).min(data_vec.len());
                        (
                            format!("BODY[{section_label}]<{offset}>"),
                            &data_vec[start..end],
                        )
                    } else {
                        (format!("BODY[{section_label}]"), &data_vec[..])
                    };
                    parts.push(format_literal_item(&full_label, slice));
                }
                _ => {}
            }
        }

        if include_uid {
            parts.insert(0, format!("UID {}", m.uid).into_bytes());
        }

        let w = reader.get_mut();
        w.write_all(format!("* {seq} FETCH (").as_bytes()).await?;
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                w.write_all(b" ").await?;
            }
            w.write_all(part).await?;
        }
        w.write_all(b")\r\n").await?;
        w.flush().await?;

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
    }

    write_line(reader.get_mut(), &format!("{tag} OK FETCH completed")).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_store<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &ImapSession,
    tag: &str,
    seq_set: &SequenceSet,
    kind: StoreType,
    response: StoreResponse,
    flags: &[Flag<'_>],
    by_uid: bool,
) -> Result<()> {
    let (Some(rt), Some(folder)) = (&session.authed, &session.selected) else {
        write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
        return Ok(());
    };
    if session.read_only {
        write_line(reader.get_mut(), &format!("{tag} NO Mailbox is read-only")).await?;
        return Ok(());
    }
    let msgs = state.store.list_messages(folder.id)?;
    let max_id = if by_uid {
        msgs.last().map(|m| m.uid).unwrap_or(0)
    } else {
        msgs.len() as u32
    };

    let has_seen = flags.iter().any(|f| matches!(f, Flag::Seen));
    let has_flagged = flags.iter().any(|f| matches!(f, Flag::Flagged));
    let has_answered = flags.iter().any(|f| matches!(f, Flag::Answered));
    let has_deleted = flags.iter().any(|f| matches!(f, Flag::Deleted));
    let has_draft = flags.iter().any(|f| matches!(f, Flag::Draft));

    for (idx, m) in msgs.iter().enumerate() {
        let seq = (idx + 1) as u32;
        let id = if by_uid { m.uid } else { seq };
        if !seq_set_contains(seq_set, id, max_id) {
            continue;
        }

        let (seen, flagged, answered, deleted, draft) = match kind {
            StoreType::Add => (
                has_seen.then_some(true),
                has_flagged.then_some(true),
                has_answered.then_some(true),
                has_deleted.then_some(true),
                has_draft.then_some(true),
            ),
            StoreType::Remove => (
                has_seen.then_some(false),
                has_flagged.then_some(false),
                has_answered.then_some(false),
                has_deleted.then_some(false),
                has_draft.then_some(false),
            ),
            StoreType::Replace => (
                Some(has_seen),
                Some(has_flagged),
                Some(has_answered),
                Some(has_deleted),
                Some(has_draft),
            ),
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
            if matches!(response, StoreResponse::Answer) {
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_move_or_copy<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    state: &BridgeState,
    session: &ImapSession,
    tag: &str,
    seq_set: &SequenceSet,
    dest_mailbox: &Mailbox<'_>,
    by_uid: bool,
    is_move: bool,
) -> Result<()> {
    let (Some(rt), Some(folder)) = (&session.authed, &session.selected) else {
        write_line(reader.get_mut(), &format!("{tag} NO No mailbox selected")).await?;
        return Ok(());
    };
    let dest_name = mailbox_to_string(dest_mailbox);
    let Some(dest_folder) = state
        .store
        .get_folder_by_imap_name(&rt.config.email, &dest_name)?
    else {
        write_line(
            reader.get_mut(),
            &format!("{tag} NO [TRYCREATE] Mailbox not found"),
        )
        .await?;
        return Ok(());
    };
    let msgs = state.store.list_messages(folder.id)?;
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
        if is_move {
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
    let verb = if is_move { "MOVE" } else { "COPY" };
    write_line(reader.get_mut(), &format!("{tag} OK {verb} completed")).await?;
    Ok(())
}

fn eval_search_key(
    key: &SearchKey<'_>,
    m: &MessageRow,
    seq: u32,
    max_seq: u32,
    max_uid: u32,
) -> bool {
    match key {
        SearchKey::All => true,
        SearchKey::And(keys) => keys
            .as_ref()
            .iter()
            .all(|k| eval_search_key(k, m, seq, max_seq, max_uid)),
        SearchKey::Or(a, b) => {
            eval_search_key(a, m, seq, max_seq, max_uid)
                || eval_search_key(b, m, seq, max_seq, max_uid)
        }
        SearchKey::Not(inner) => !eval_search_key(inner, m, seq, max_seq, max_uid),
        SearchKey::SequenceSet(ss) => seq_set_contains(ss, seq, max_seq),
        SearchKey::Uid(ss) => seq_set_contains(ss, m.uid, max_uid),
        SearchKey::Seen => m.seen,
        SearchKey::Unseen => !m.seen,
        SearchKey::Flagged => m.flagged,
        SearchKey::Unflagged => !m.flagged,
        SearchKey::Deleted => m.deleted,
        SearchKey::Undeleted => !m.deleted,
        SearchKey::Answered => m.answered,
        SearchKey::Unanswered => !m.answered,
        SearchKey::Draft => m.draft,
        SearchKey::Undraft => !m.draft,
        SearchKey::Recent | SearchKey::New => false,
        SearchKey::Old => true,
        SearchKey::From(s) => contains_ci(&m.from_addr, &astring_to_string(s)),
        SearchKey::To(s) => contains_ci(&m.to_addr, &astring_to_string(s)),
        SearchKey::Cc(s) => contains_ci(&m.cc_addr, &astring_to_string(s)),
        SearchKey::Subject(s) => contains_ci(&m.subject, &astring_to_string(s)),
        SearchKey::Text(s) | SearchKey::Body(s) => {
            let needle = astring_to_string(s);
            contains_ci(&m.subject, &needle)
                || contains_ci(&m.from_addr, &needle)
                || contains_ci(&m.to_addr, &needle)
        }
        SearchKey::Larger(n) => m.size > (*n as usize),
        SearchKey::Smaller(n) => m.size < (*n as usize),
        SearchKey::Before(d) | SearchKey::SentBefore(d) => msg_date(m) < imap_naive_date(d),
        SearchKey::On(d) | SearchKey::SentOn(d) => msg_date(m) == imap_naive_date(d),
        SearchKey::Since(d) | SearchKey::SentSince(d) => msg_date(m) >= imap_naive_date(d),
        _ => true,
    }
}

fn msg_date(m: &MessageRow) -> NaiveDate {
    DateTime::<Utc>::from_timestamp(m.received_ts, 0)
        .unwrap_or_else(Utc::now)
        .date_naive()
}

fn imap_naive_date(d: &imap_codec::imap_types::datetime::NaiveDate) -> NaiveDate {
    *d.as_ref()
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn seq_set_contains(seq_set: &SequenceSet, id: u32, max_id: u32) -> bool {
    for seq in seq_set.0.as_ref() {
        match seq {
            Sequence::Single(v) => {
                let target = match v {
                    SeqOrUid::Value(n) => n.get(),
                    SeqOrUid::Asterisk => max_id,
                };
                if id == target {
                    return true;
                }
            }
            Sequence::Range(a, b) => {
                let start = match a {
                    SeqOrUid::Value(n) => n.get(),
                    SeqOrUid::Asterisk => max_id,
                };
                let end = match b {
                    SeqOrUid::Value(n) => n.get(),
                    SeqOrUid::Asterisk => max_id,
                };
                let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
                if id >= lo && id <= hi {
                    return true;
                }
            }
        }
    }
    false
}

fn astring_to_string(a: &AString<'_>) -> String {
    String::from_utf8_lossy(a.as_ref()).to_string()
}

fn mailbox_to_string(m: &Mailbox<'_>) -> String {
    match m {
        Mailbox::Inbox => "INBOX".to_string(),
        Mailbox::Other(other) => String::from_utf8_lossy(other.as_ref()).to_string(),
    }
}

fn list_mailbox_to_string(m: &ListMailbox<'_>) -> String {
    match m {
        ListMailbox::Token(t) => String::from_utf8_lossy(t.as_ref()).to_string(),
        ListMailbox::String(s) => String::from_utf8_lossy(s.as_ref()).to_string(),
    }
}

fn format_literal_item(label: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + data.len() + 16);
    out.extend_from_slice(format!("{label} {{{}}}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out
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
        .unwrap_or_else(|| quote_imap(&format!("<{}@zohobr.local>", m.zoho_message_id)));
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

fn extract_body_only(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[pos + 4..]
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
    s.push_str(&format!(
        "From: {}\r\n",
        m.from_addr.replace(['\r', '\n'], " ")
    ));
    s.push_str(&format!(
        "To: {}\r\n",
        m.to_addr.replace(['\r', '\n'], " ")
    ));
    if !m.cc_addr.trim().is_empty() {
        s.push_str(&format!(
            "Cc: {}\r\n",
            m.cc_addr.replace(['\r', '\n'], " ")
        ));
    }
    s.push_str(&format!(
        "Subject: {}\r\n",
        m.subject.replace(['\r', '\n'], " ")
    ));
    s.push_str(&format!(
        "Message-ID: {}\r\n",
        msg_id.replace(['\r', '\n'], " ")
    ));
    s.push_str("\r\n");
    s.into_bytes()
}

fn filter_headers(hdr: &[u8], wanted: &[String], invert: bool) -> Vec<u8> {
    let text = String::from_utf8_lossy(hdr);
    let mut out = String::new();
    let mut keep_current = false;
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if keep_current {
                out.push_str(line);
                out.push_str("\r\n");
            }
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let matches = wanted.iter().any(|w| w.eq_ignore_ascii_case(name.trim()));
            keep_current = if invert { !matches } else { matches };
            if keep_current {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn quote_imap(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn imap_pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" || pattern == "%" {
        return true;
    }
    pattern.eq_ignore_ascii_case(name)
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
    fn imap_codec_parses_search_not_deleted() {
        let (_, cmd) = CommandCodec::default()
            .decode(b"A1 UID SEARCH NOT DELETED\r\n")
            .unwrap();
        match cmd.body {
            CommandBody::Search { criteria, uid, .. } => {
                assert!(uid);
                let msg = MessageRow {
                    id: 1,
                    account_email: "a@b.com".into(),
                    folder_id: 1,
                    uid: 42,
                    zoho_message_id: "z1".into(),
                    message_id_header: None,
                    subject: "Hi".into(),
                    from_addr: "x@y.com".into(),
                    to_addr: "a@b.com".into(),
                    cc_addr: String::new(),
                    received_ts: 1700000000,
                    size: 100,
                    seen: false,
                    flagged: false,
                    answered: false,
                    deleted: false,
                    draft: false,
                    raw_rfc822: None,
                };
                assert!(criteria
                    .as_ref()
                    .iter()
                    .all(|k| eval_search_key(k, &msg, 1, 1, 42)));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
